package preflight

import (
	"context"
	"fmt"
	"math/big"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/rformer/fair-app/internal/scanner"
	"github.com/rformer/fair-app/internal/scanner/kube"
)

// --- no_egress (air-gapped) ----------------------------------------------------

type egressPolicy struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Spec struct {
		Egress []struct {
			To []struct {
				IPBlock *struct {
					CIDR   string   `json:"cidr"`
					Except []string `json:"except"`
				} `json:"ipBlock"`
				PodSelector       *selector `json:"podSelector"`
				NamespaceSelector *selector `json:"namespaceSelector"`
			} `json:"to"`
			Ports []any `json:"ports"`
		} `json:"egress"`
	} `json:"spec"`
}

type proxyPod struct {
	Metadata struct {
		Name            string            `json:"name"`
		Namespace       string            `json:"namespace"`
		Labels          map[string]string `json:"labels"`
		OwnerReferences []struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"ownerReferences"`
	} `json:"metadata"`
	Spec struct {
		Containers     []envContainer `json:"containers"`
		InitContainers []envContainer `json:"initContainers"`
	} `json:"spec"`
}

type envContainer struct {
	Name string `json:"name"`
	Env  []struct {
		Name string `json:"name"`
	} `json:"env"`
}

// workload names a pod by its controller ("<ns>/Deployment/<name>"), so a
// finding's subject survives pod restarts.
func (p proxyPod) workload() string {
	ns := p.Metadata.Namespace
	if len(p.Metadata.OwnerReferences) == 0 {
		return ns + "/Pod/" + p.Metadata.Name
	}
	o := p.Metadata.OwnerReferences[0]
	if h := p.Metadata.Labels["pod-template-hash"]; o.Kind == "ReplicaSet" && h != "" && strings.HasSuffix(o.Name, "-"+h) {
		return ns + "/Deployment/" + strings.TrimSuffix(o.Name, "-"+h)
	}
	return ns + "/" + o.Kind + "/" + o.Name
}

// proxyVariables are the environment variables that route a workload's
// connections through a proxy.
var proxyVariables = []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FTP_PROXY", "GRPC_PROXY"}

// runNoEgress (air-gapped): the platform namespaces' NetworkPolicies allow
// no egress beyond the cluster and the brought dependencies (no rule
// allowing every destination and port, no ipBlock reaching addresses
// outside the private ranges), no platform workload sets a proxy, and,
// when the install ran the probe pair with an egress target, its pod could
// not connect out. A port-only rule (the brought dependencies' ports, at
// addresses the chart cannot know) is not an egress path by itself.
func runNoEgress(ctx context.Context, in Input) (scanner.Result, error) {
	var res scanner.Result
	c := noEgressCheck
	for _, ns := range platformNamespaces(in) {
		objs, _, err := in.Reader.List(ctx, kube.NetworkPolicies, ns)
		if err != nil {
			return res, err
		}
		pols, err := decodeAll[egressPolicy](objs)
		if err != nil {
			return res, err
		}
		sort.Slice(pols, func(i, j int) bool { return pols[i].Metadata.Name < pols[j].Metadata.Name })
		for _, p := range pols {
			var problems []string
			for i, r := range p.Spec.Egress {
				if len(r.To) == 0 && len(r.Ports) == 0 {
					problems = append(problems, fmt.Sprintf("egress rule %d allows every destination and port", i))
					continue
				}
				for _, to := range r.To {
					if to.IPBlock == nil {
						continue
					}
					out, err := reachesOutside(to.IPBlock.CIDR, to.IPBlock.Except)
					if err != nil {
						problems = append(problems, fmt.Sprintf("egress rule %d: %v", i, err))
					} else if out {
						problems = append(problems, fmt.Sprintf("egress rule %d allows %s, which reaches addresses outside the private ranges", i, to.IPBlock.CIDR))
					}
				}
			}
			if len(problems) > 0 {
				res.Findings = append(res.Findings, finding(c, "high", "networkpolicy/"+ns+"/"+p.Metadata.Name,
					map[string]any{"namespace": ns, "policy": p.Metadata.Name, "problems": problems}))
			}
		}
		pods, _, err := in.Reader.List(ctx, kube.Pods, ns)
		if err != nil {
			return res, err
		}
		ps, err := decodeAll[proxyPod](pods)
		if err != nil {
			return res, err
		}
		proxied := map[string][]string{}
		for _, p := range ps {
			for _, ctr := range append(slices.Clone(p.Spec.InitContainers), p.Spec.Containers...) {
				for _, e := range ctr.Env {
					if slices.Contains(proxyVariables, strings.ToUpper(e.Name)) && !slices.Contains(proxied[p.workload()], ctr.Name+": "+e.Name) {
						proxied[p.workload()] = append(proxied[p.workload()], ctr.Name+": "+e.Name)
					}
				}
			}
		}
		for _, w := range sortedKeys(proxied) {
			vars := proxied[w]
			sort.Strings(vars)
			res.Findings = append(res.Findings, finding(c, "high", "workload/"+w,
				map[string]any{"workload": w, "proxy_variables": vars, "problem": "the workload routes connections through a proxy"}))
		}
	}
	if p := in.Probe; p != nil && p.EgressTried {
		detail := map[string]any{"target": p.EgressTarget}
		if p.EgressReached {
			detail["problem"] = "the probe's pod connected to an address outside the cluster"
			res.Findings = append(res.Findings, finding(c, "high", "cluster/egress", detail))
		} else {
			res.Observations = append(res.Observations, observation(c, "cluster/egress", "verified", detail))
		}
	}
	return res, nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// notOutside are the ranges no egress to which leaves the installation:
// private, shared (carrier-grade NAT), link-local, loopback, "this network",
// multicast and reserved; IPv6 unique-local, link-local and loopback.
var notOutside = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
		"224.0.0.0/3", "::1/128", "fc00::/7", "fe80::/10"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// reachesOutside reports whether a NetworkPolicy ipBlock (cidr minus its
// excepts) contains any address outside notOutside.
func reachesOutside(cidr string, except []string) (bool, error) {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false, fmt.Errorf("ipBlock %q is not a CIDR", cidr)
	}
	p = p.Masked()
	lo, hi := prefixRange(p)
	type span struct{ lo, hi *big.Int }
	var removed []span
	add := func(q netip.Prefix) {
		if q.Addr().Is4() == p.Addr().Is4() {
			l, h := prefixRange(q.Masked())
			removed = append(removed, span{l, h})
		}
	}
	for _, e := range except {
		q, err := netip.ParsePrefix(e)
		if err != nil {
			return false, fmt.Errorf("ipBlock except %q is not a CIDR", e)
		}
		add(q)
	}
	for _, q := range notOutside {
		add(q)
	}
	sort.Slice(removed, func(i, j int) bool { return removed[i].lo.Cmp(removed[j].lo) < 0 })
	cur := new(big.Int).Set(lo)
	one := big.NewInt(1)
	for _, r := range removed {
		if r.hi.Cmp(cur) < 0 {
			continue
		}
		if r.lo.Cmp(cur) > 0 {
			return true, nil // cur is outside every removed range
		}
		cur = new(big.Int).Add(r.hi, one)
		if cur.Cmp(hi) > 0 {
			return false, nil
		}
	}
	return cur.Cmp(hi) <= 0, nil
}

// prefixRange is a prefix's first and last address as integers.
func prefixRange(p netip.Prefix) (lo, hi *big.Int) {
	lo = new(big.Int).SetBytes(p.Addr().AsSlice())
	size := new(big.Int).Lsh(big.NewInt(1), uint(p.Addr().BitLen()-p.Bits())) // #nosec G115 -- 0 to 128
	hi = new(big.Int).Sub(new(big.Int).Add(lo, size), big.NewInt(1))
	return lo, hi
}

// --- label selectors -----------------------------------------------------------

// selector is a metav1.LabelSelector; a nil selector selects everything.
type selector struct {
	MatchLabels      map[string]string `json:"matchLabels"`
	MatchExpressions []struct {
		Key      string   `json:"key"`
		Operator string   `json:"operator"`
		Values   []string `json:"values"`
	} `json:"matchExpressions"`
}

func (s *selector) empty() bool {
	return s == nil || (len(s.MatchLabels) == 0 && len(s.MatchExpressions) == 0)
}

func (s *selector) matches(labels map[string]string) bool {
	if s == nil {
		return true
	}
	for k, v := range s.MatchLabels {
		if labels[k] != v {
			return false
		}
	}
	for _, e := range s.MatchExpressions {
		v, has := labels[e.Key]
		in := slices.Contains(e.Values, v)
		switch e.Operator {
		case "In":
			if !has || !in {
				return false
			}
		case "NotIn":
			if has && in {
				return false
			}
		case "Exists":
			if !has {
				return false
			}
		case "DoesNotExist":
			if has {
				return false
			}
		default:
			return false
		}
	}
	return true
}
