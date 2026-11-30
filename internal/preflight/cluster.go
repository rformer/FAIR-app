package preflight

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/rformer/fair-app/internal/scanner"
	"github.com/rformer/fair-app/internal/scanner/checks"
	"github.com/rformer/fair-app/internal/scanner/kube"
	"github.com/rformer/fair-app/pkg/settings"
)

// The preflight-only cluster checks (F-014 T-14; AC-16, AC-17; design
// §3.7, D-OQ6). Each reads the cluster through Input (the overlay of the
// live cluster with the release applied, and the live cluster itself where
// what the API serves matters); none writes. The install-time network
// probe, the one part that creates objects, runs only in an install given
// write access (RunNetworkProbe), never in a read-only run.
//
// Hard floor (design §3.7): none of these checks' findings is on it, so
// each failed finding refuses unless overridden (never in SaaS, OQ4).

// Key store kinds (the decisions' key_store.kind, F-001 T-41).
const (
	KeyStoreSecrets = "kubernetes-secrets" // #nosec G101 -- a key store kind, not a credential
	KeyStoreOpenBao = "openbao"
)

// BundledOpenBaoAddress is the bundled OpenBao's in-cluster address
// (deploy/bundled/openbao; the sidecars' deploy/k8s/keys/openbao/*.hcl).
const BundledOpenBaoAddress = "https://openbao.openbao.svc:8200"

// ClusterOptions configure the cluster checks: what the decisions and the
// verified package say about the target.
type ClusterOptions struct {
	// Platforms is the package's platforms.json (kubernetes_version).
	Platforms *Platforms
	// KeyStore is the mode's key store (secret_store).
	KeyStore KeyStore
	// SecretsEncryption is the decisions' attestation that the cluster
	// encrypts Secrets at rest (its reason; "" none): recorded "attested,
	// not verified" where the API does not show it.
	SecretsEncryption string
	// MaxClockSkew bounds clock_skew (0: the profile's audit.max_clock_skew).
	MaxClockSkew time.Duration
	// NetworkProbe, given only by an install, runs the probe pair (D-OQ6).
	NetworkProbe *ProbeOptions
	// HTTPClient returns the client secret_store reaches OpenBao with
	// (nil: TLS 1.2 or later verified against ca, or the system roots).
	HTTPClient func(ca []byte) (*http.Client, error)
}

// KeyStore is the key store the decisions chose.
type KeyStore struct {
	Kind    string // KeyStoreSecrets (default) or KeyStoreOpenBao
	Address string // a brought OpenBao's https URL
	CA      []byte // its CA (PEM)
	Bundled bool   // the bundled OpenBao (the release creates it)
}

// versionReader is a reader that also tells the API server's version and
// time (kube.Client).
type versionReader interface {
	ServerVersion(ctx context.Context) (kube.Version, time.Time, error)
}

var (
	kubernetesVersionCheck = Check{ID: "kubernetes_version", Title: "Kubernetes version and distribution are supported",
		Controls:    []string{"CM-2", "SA-22"},
		Remediation: "Run a Kubernetes minor and distribution that platforms.json lists as supported (upgrade the cluster, or move to a supported distribution)."}
	networkPluginCheck = Check{ID: "network_plugin", Title: "The network plugin enforces NetworkPolicies",
		Controls:    []string{"SC-7", "AC-4"},
		Remediation: "Run a network plugin that enforces NetworkPolicies, default deny included (Calico, Cilium, Canal, Antrea, OVN-Kubernetes, OpenShift SDN); kind's kindnet and Flannel do not."}
	admissionPolicyCheck = Check{ID: "admission_policy", Title: "Signature-verifying admission covers the platform namespaces and fails closed",
		Controls:    []string{"CM-14", "SI-7"},
		Remediation: "Make the image signature verifier's webhook or policy select every platform namespace (for the Sigstore policy-controller, label them policy.sigstore.dev/include=true) for Pod creation, with failurePolicy Fail."}
	secretStoreCheck = Check{ID: "secret_store", Title: "The key store is served",
		Controls:    []string{"SC-12", "SC-28"},
		Remediation: "Make the chosen key store available: OpenBao initialized, unsealed and reachable over TLS; for Kubernetes Secrets, encryption at rest enabled (and attested in the decisions where the API does not show it) and, in SaaS, the External Secrets Operator installed."}
	clockSkewCheck = Check{ID: "clock_skew", Title: "Cluster clocks are synchronized",
		Controls:    []string{"AU-8"},
		Remediation: "Synchronize the cluster's and the installer's clocks with NTP, within audit.max_clock_skew."}
	noEgressCheck = Check{ID: "no_egress", Title: "No egress path from the platform namespaces (air-gapped)",
		Controls:    []string{"SC-7", "AC-4"},
		Remediation: "Remove egress to addresses outside the cluster and the brought dependencies from the platform namespaces' NetworkPolicies, and proxy settings from the platform workloads."}
)

func init() {
	for _, c := range []struct {
		c   Check
		run func(context.Context, Input) (scanner.Result, error)
	}{
		{kubernetesVersionCheck, runKubernetesVersion},
		{networkPluginCheck, runNetworkPlugin},
		{admissionPolicyCheck, runAdmissionPolicy},
		{secretStoreCheck, runSecretStore},
		{clockSkewCheck, runClockSkew},
		{noEgressCheck, runNoEgress},
	} {
		chk := c.c
		chk.run = c.run
		if chk.ID == secretStoreCheck.ID {
			chk.pending = endpointPending // the bundled OpenBao, before install
		}
		if chk.ID == noEgressCheck.ID {
			chk.Modes = []string{ModeAirGapped}
		}
		register(chk)
	}
}

func finding(c Check, severity, subject string, detail map[string]any) scanner.Finding {
	b, _ := json.Marshal(detail)
	return scanner.Finding{CheckID: c.ID, Severity: severity, Controls: c.Controls, Subject: subject, DetailJSON: string(b), Remediation: c.Remediation}
}

func observation(c Check, subject, method string, detail map[string]any) scanner.Observation {
	b, _ := json.Marshal(detail)
	return scanner.Observation{CheckID: c.ID, Subject: subject, Method: method, DetailJSON: string(b)}
}

func decodeAll[T any](objs []kube.Object) ([]T, error) {
	out := make([]T, 0, len(objs))
	for _, o := range objs {
		var t T
		if err := json.Unmarshal(o.Raw, &t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, nil
}

// --- kubernetes_version ------------------------------------------------------

type node struct {
	Metadata struct {
		Name   string            `json:"name"`
		Labels map[string]string `json:"labels"`
	} `json:"metadata"`
	Spec struct {
		ProviderID string `json:"providerID"`
	} `json:"spec"`
	Status struct {
		NodeInfo struct {
			KubeletVersion string `json:"kubeletVersion"`
		} `json:"nodeInfo"`
		Conditions []struct {
			Type              string `json:"type"`
			Status            string `json:"status"`
			LastHeartbeatTime string `json:"lastHeartbeatTime"`
		} `json:"conditions"`
	} `json:"status"`
}

func listNodes(ctx context.Context, r scanner.Reader) ([]node, error) {
	objs, _, err := r.List(ctx, kube.Nodes, "")
	if err != nil {
		return nil, err
	}
	ns, err := decodeAll[node](objs)
	sort.Slice(ns, func(i, j int) bool { return ns[i].Metadata.Name < ns[j].Metadata.Name })
	return ns, err
}

// runKubernetesVersion: the API server's version (its /version; the oldest
// kubelet when the server does not say) is a minor platforms.json supports
// (at least the minimum, at most the newest tested), every kubelet at least
// the minimum, and the distribution, recognized from the version strings
// and the nodes, one platforms.json lists.
func runKubernetesVersion(ctx context.Context, in Input) (scanner.Result, error) {
	var res scanner.Result
	p := in.Cluster.Platforms
	if p == nil {
		return res, errors.New("no supported platforms list (the package's platforms.json)")
	}
	nodes, err := listNodes(ctx, in.Reader)
	if err != nil {
		return res, err
	}
	server := ""
	if vr, ok := in.Live.(versionReader); ok {
		if v, _, err := vr.ServerVersion(ctx); err == nil {
			server = v.GitVersion
		}
	}
	version, source := server, "api-server"
	if version == "" {
		source = "nodes"
		best := -1
		for _, n := range nodes {
			if m, ok := kubeMinor(n.Status.NodeInfo.KubeletVersion); ok && (best < 0 || m < best) {
				version, best = n.Status.NodeInfo.KubeletVersion, m
			}
		}
	}
	if version == "" {
		return res, errors.New("neither the API server's /version nor any node's kubelet version could be read")
	}
	c := kubernetesVersionCheck
	minimum, _ := minorOf(p.Minimum)
	detail := map[string]any{"version": version, "source": source, "minimum": p.Minimum, "tested": p.Tested}
	switch m, ok := kubeMinor(version); {
	case !ok:
		detail["problem"] = "the version is not recognized"
		res.Findings = append(res.Findings, finding(c, "high", "cluster/version", detail))
	case m < minimum:
		detail["problem"] = "below the supported minimum " + p.Minimum
		res.Findings = append(res.Findings, finding(c, "high", "cluster/version", detail))
	case m > p.newest():
		detail["problem"] = fmt.Sprintf("newer than the newest tested minor 1.%d", p.newest())
		res.Findings = append(res.Findings, finding(c, "medium", "cluster/version", detail))
	default:
		res.Observations = append(res.Observations, observation(c, "cluster/version", "verified", detail))
	}
	for _, n := range nodes {
		kv := n.Status.NodeInfo.KubeletVersion
		if m, ok := kubeMinor(kv); ok && m < minimum {
			res.Findings = append(res.Findings, finding(c, "high", "node/"+n.Metadata.Name,
				map[string]any{"node": n.Metadata.Name, "kubelet": kv, "problem": "kubelet below the supported minimum " + p.Minimum}))
		}
	}
	dist, evidence := distributionOf(server, nodes)
	dd := map[string]any{"distribution": dist, "evidence": evidence, "supported": p.Distributions}
	if p.supports(dist) {
		res.Observations = append(res.Observations, observation(c, "cluster/distribution", "verified", dd))
	} else {
		dd["problem"] = "not a supported distribution"
		res.Findings = append(res.Findings, finding(c, "high", "cluster/distribution", dd))
	}
	return res, nil
}

// distributionOf recognizes the distribution from the version strings and
// the nodes' labels and provider IDs; anything unmarked is upstream
// Kubernetes ("kubernetes", kind included).
func distributionOf(server string, nodes []node) (name, evidence string) {
	for _, n := range nodes {
		switch id := n.Metadata.Labels["node.openshift.io/os_id"]; {
		case id == "rhcos":
			return "openshift", "node label node.openshift.io/os_id=rhcos"
		case id != "":
			return "okd", "node label node.openshift.io/os_id=" + id
		}
	}
	versions := []string{server}
	for _, n := range nodes {
		versions = append(versions, n.Status.NodeInfo.KubeletVersion)
	}
	for _, v := range versions {
		for _, m := range []struct{ marker, name string }{{"+rke2", "rke2"}, {"+k3s", "k3s"}, {"-eks-", "eks"}, {"-gke.", "gke"}} {
			if strings.Contains(v, m.marker) {
				return m.name, "version " + v
			}
		}
	}
	for _, n := range nodes {
		switch pid := n.Spec.ProviderID; {
		case n.Metadata.Labels["kubernetes.azure.com/cluster"] != "" || strings.HasPrefix(pid, "azure://"):
			return "aks", "node " + n.Metadata.Name + " is an AKS node"
		case n.Metadata.Labels["eks.amazonaws.com/nodegroup"] != "":
			return "eks", "node label eks.amazonaws.com/nodegroup"
		case strings.HasPrefix(pid, "kind://"):
			return "kubernetes", "kind (upstream Kubernetes): provider " + pid
		}
	}
	return "kubernetes", "no distribution marker (upstream Kubernetes)"
}

// --- network_plugin ----------------------------------------------------------

type daemonSet struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Spec struct {
		Template struct {
			Spec struct {
				Containers []struct {
					Name string `json:"name"`
				} `json:"containers"`
			} `json:"spec"`
		} `json:"template"`
	} `json:"spec"`
}

func (d daemonSet) has(container string) bool {
	return slices.ContainsFunc(d.Spec.Template.Spec.Containers, func(c struct {
		Name string `json:"name"`
	}) bool {
		return c.Name == container
	})
}

// networkPlugins recognize a network plugin by its DaemonSet (D-OQ6):
// whether it enforces NetworkPolicies, default deny included.
var networkPlugins = []struct {
	name     string
	enforces bool
	match    func(daemonSet) bool
}{
	{"Calico", true, named("calico-node")},
	{"Canal", true, named("canal", "rke2-canal")}, // RKE2's default
	{"Cilium", true, named("cilium", "anetd")},    // anetd: GKE Dataplane V2
	{"Antrea", true, named("antrea-agent")},
	{"OVN-Kubernetes", true, named("ovnkube-node")},
	{"OpenShift SDN", true, func(d daemonSet) bool { return d.Metadata.Name == "sdn" && d.Metadata.Namespace == "openshift-sdn" }},
	{"Amazon VPC CNI with the network policy agent", true, func(d daemonSet) bool { return d.Metadata.Name == "aws-node" && d.has("aws-network-policy-agent") }},
	{"Amazon VPC CNI without the network policy agent", false, func(d daemonSet) bool { return d.Metadata.Name == "aws-node" && !d.has("aws-network-policy-agent") }},
	{"Azure Network Policy Manager", true, named("azure-npm")},
	{"kindnet", false, named("kindnet")},
	{"Flannel", false, named("kube-flannel-ds", "kube-flannel")},
}

func named(names ...string) func(daemonSet) bool {
	return func(d daemonSet) bool { return slices.Contains(names, d.Metadata.Name) }
}

// runNetworkPlugin: a recognized NetworkPolicy-enforcing plugin (read-only
// runs), or, when the install ran the probe pair, the probe's outcome: a
// pod under default deny is not reached, and is once allowed.
func runNetworkPlugin(ctx context.Context, in Input) (scanner.Result, error) {
	var res scanner.Result
	c := networkPluginCheck
	if in.ProbeErr != nil {
		return res, fmt.Errorf("the install-time network probe: %w", in.ProbeErr)
	}
	objs, _, err := in.Reader.List(ctx, kube.DaemonSets, "")
	if err != nil {
		return res, err
	}
	dss, err := decodeAll[daemonSet](objs)
	if err != nil {
		return res, err
	}
	type seen struct {
		plugin, daemonSet string
		enforces          bool
	}
	var found []seen
	for _, d := range dss {
		for _, p := range networkPlugins {
			if p.match(d) {
				found = append(found, seen{p.name, d.Metadata.Namespace + "/" + d.Metadata.Name, p.enforces})
				break
			}
		}
	}
	sort.Slice(found, func(i, j int) bool { return found[i].daemonSet < found[j].daemonSet })
	var enforcing, others []string
	for _, f := range found {
		if f.enforces {
			enforcing = append(enforcing, f.plugin+" ("+f.daemonSet+")")
		} else {
			others = append(others, f.plugin+" ("+f.daemonSet+")")
		}
	}
	const subject = "cluster/network-plugin"
	if p := in.Probe; p != nil {
		detail := map[string]any{"plugins": append(slices.Clone(enforcing), others...), "probe": p.Steps}
		switch {
		case !p.DenyEnforced:
			detail["problem"] = "the probe's client reached its server under a default-deny policy: NetworkPolicies are not enforced"
			res.Findings = append(res.Findings, finding(c, "high", subject, detail))
		case !p.AllowWorks:
			detail["problem"] = "the probe's allowed connection failed: enforcement could not be confirmed"
			res.Findings = append(res.Findings, finding(c, "medium", subject, detail))
		default:
			res.Observations = append(res.Observations, observation(c, subject, "verified", detail))
		}
		if len(p.Leftovers) > 0 {
			res.Findings = append(res.Findings, finding(c, "low", "cluster/network-probe",
				map[string]any{"problem": "the probe's objects could not all be deleted", "left": p.Leftovers}))
		}
		return res, nil
	}
	switch {
	case len(enforcing) > 0:
		res.Observations = append(res.Observations, observation(c, subject, "recognized", map[string]any{"plugins": enforcing}))
	case len(others) > 0:
		res.Findings = append(res.Findings, finding(c, "high", subject,
			map[string]any{"plugins": others, "problem": "the network plugin does not enforce NetworkPolicies"}))
	default:
		res.Findings = append(res.Findings, finding(c, "high", subject,
			map[string]any{"plugins": []string{}, "problem": "no NetworkPolicy-enforcing network plugin is recognized by its DaemonSet"}))
	}
	return res, nil
}

// --- admission_policy --------------------------------------------------------

type admissionRule struct {
	Operations []string `json:"operations"`
	Resources  []string `json:"resources"`
}

type admissionConfig struct {
	Metadata struct {
		Name        string            `json:"name"`
		Annotations map[string]string `json:"annotations"`
	} `json:"metadata"`
	Spec struct { // ValidatingAdmissionPolicy
		FailurePolicy    *string `json:"failurePolicy"`
		MatchConstraints *struct {
			NamespaceSelector *selector       `json:"namespaceSelector"`
			ResourceRules     []admissionRule `json:"resourceRules"`
		} `json:"matchConstraints"`
	} `json:"spec"`
	Webhooks []struct { // ValidatingWebhookConfiguration
		Name              string          `json:"name"`
		FailurePolicy     *string         `json:"failurePolicy"`
		NamespaceSelector *selector       `json:"namespaceSelector"`
		ObjectSelector    *selector       `json:"objectSelector"`
		Rules             []admissionRule `json:"rules"`
	} `json:"webhooks"`
}

// coversPodCreation: rules, when listed, include Pod creation.
func coversPodCreation(rules []admissionRule) bool {
	if len(rules) == 0 {
		return true
	}
	for _, r := range rules {
		if (slices.Contains(r.Resources, "pods") || slices.Contains(r.Resources, "*") || slices.Contains(r.Resources, "*/*")) &&
			(slices.Contains(r.Operations, "CREATE") || slices.Contains(r.Operations, "*")) {
			return true
		}
	}
	return false
}

// platformNamespaces are the release's namespaces and the scanner's.
func platformNamespaces(in Input) []string {
	set := map[string]bool{}
	for _, o := range in.Release {
		if o["kind"] == "Namespace" {
			set[str(o, "metadata", "name")] = true
		}
	}
	for _, ns := range in.Scope.Namespaces {
		set[ns] = true
	}
	out := make([]string, 0, len(set))
	for ns := range set {
		out = append(out, ns)
	}
	sort.Strings(out)
	return out
}

// runAdmissionPolicy: every platform namespace is selected, for Pod
// creation, by an image signature verifier (signature_admission's rule of
// what a verifier is) that fails closed.
func runAdmissionPolicy(ctx context.Context, in Input) (scanner.Result, error) {
	var res scanner.Result
	c := admissionPolicyCheck
	nsObjs, _, err := in.Reader.List(ctx, kube.Namespaces, "")
	if err != nil {
		return res, err
	}
	labels := map[string]map[string]string{}
	for _, o := range nsObjs {
		l := map[string]string{"kubernetes.io/metadata.name": o.Metadata.Name}
		for k, v := range o.Metadata.Labels {
			l[k] = v
		}
		labels[o.Metadata.Name] = l
	}
	type verifier struct {
		name     string
		failOpen bool
		applies  func(map[string]string) bool
	}
	var verifiers []verifier
	for _, r := range []kube.Resource{kube.ValidatingAdmissionPolicies, kube.ValidatingWebhookConfigurations} {
		objs, _, err := in.Reader.List(ctx, r, "")
		if errors.Is(err, kube.ErrNotFound) {
			continue
		}
		if err != nil {
			return res, err
		}
		cfgs, err := decodeAll[admissionConfig](objs)
		if err != nil {
			return res, err
		}
		for _, a := range cfgs {
			names := []string{a.Metadata.Name}
			for _, w := range a.Webhooks {
				names = append(names, w.Name)
			}
			if !checks.VerifiesSignatures(a.Metadata.Annotations, names...) {
				continue
			}
			if r == kube.ValidatingAdmissionPolicies {
				mc := a.Spec.MatchConstraints
				verifiers = append(verifiers, verifier{name: r.Plural + "/" + a.Metadata.Name, failOpen: ignored(a.Spec.FailurePolicy),
					applies: func(l map[string]string) bool {
						return mc == nil || (mc.NamespaceSelector.matches(l) && coversPodCreation(mc.ResourceRules))
					}})
				continue
			}
			for _, w := range a.Webhooks {
				verifiers = append(verifiers, verifier{name: r.Plural + "/" + a.Metadata.Name + "/" + w.Name, failOpen: ignored(w.FailurePolicy),
					applies: func(l map[string]string) bool {
						return w.NamespaceSelector.matches(l) && w.ObjectSelector.empty() && coversPodCreation(w.Rules)
					}})
			}
		}
	}
	for _, ns := range platformNamespaces(in) {
		l := labels[ns]
		if l == nil {
			l = map[string]string{"kubernetes.io/metadata.name": ns}
		}
		var closed, open []string
		for _, v := range verifiers {
			switch {
			case !v.applies(l):
			case v.failOpen:
				open = append(open, v.name)
			default:
				closed = append(closed, v.name)
			}
		}
		if len(closed) > 0 {
			continue
		}
		detail := map[string]any{"namespace": ns, "problem": "no image signature verifier selects the namespace's Pods"}
		if len(open) > 0 {
			detail["problem"], detail["fail_open"] = "only a fail-open (failurePolicy Ignore) verifier selects the namespace's Pods", open
		}
		res.Findings = append(res.Findings, finding(c, "high", "namespace/"+ns, detail))
	}
	return res, nil
}

func ignored(policy *string) bool { return policy != nil && *policy == "Ignore" }

// --- secret_store ------------------------------------------------------------

// runSecretStore: the decisions' key store is served. OpenBao: its
// /v1/sys/health answers over verified TLS 1.2+ as initialized and unsealed
// (the bundled one, which the release creates, is not assessed before
// install). Kubernetes Secrets: encrypted at rest (shown by OpenShift's
// APIServer configuration, else attested), and in SaaS the External
// Secrets API served by the cluster itself.
func runSecretStore(ctx context.Context, in Input) (scanner.Result, error) {
	var res scanner.Result
	c := secretStoreCheck
	ks := in.Cluster.KeyStore
	switch ks.Kind {
	case KeyStoreOpenBao:
		addr := ks.Address
		if ks.Bundled || addr == "" {
			addr = BundledOpenBaoAddress
		}
		u, err := url.Parse(addr)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return res, fmt.Errorf("the OpenBao address %q is not an https URL", addr)
		}
		endpoint := u.Host
		if u.Port() == "" {
			endpoint = net.JoinHostPort(u.Hostname(), "443")
		}
		status, problem := openBaoHealth(ctx, in.Cluster, ks.CA, u)
		detail := map[string]any{"store": KeyStoreOpenBao, "endpoint": endpoint, "bundled": ks.Bundled}
		if problem != "" {
			detail["problems"] = []string{problem}
			res.Findings = append(res.Findings, finding(c, "high", "keystore/openbao", detail))
		} else {
			detail["status"] = status
			res.Observations = append(res.Observations, observation(c, "keystore/openbao", "verified", detail))
		}
		return res, nil
	case "", KeyStoreSecrets:
	default:
		return res, fmt.Errorf("unknown key store kind %q", ks.Kind)
	}
	// Kubernetes Secrets: encryption at rest.
	typ := ""
	objs, _, err := in.Reader.List(ctx, kube.OpenShiftAPIServers, "")
	switch {
	case errors.Is(err, kube.ErrNotFound): // not OpenShift
	case err != nil:
		return res, err
	default:
		for _, o := range objs {
			var a struct {
				Spec struct {
					Encryption struct {
						Type string `json:"type"`
					} `json:"encryption"`
				} `json:"spec"`
			}
			if o.Metadata.Name == "cluster" && json.Unmarshal(o.Raw, &a) == nil {
				typ = a.Spec.Encryption.Type
			}
		}
	}
	const subject = "keystore/secrets-encryption"
	switch {
	case typ != "" && typ != "identity":
		res.Observations = append(res.Observations, observation(c, subject, "verified", map[string]any{"store": KeyStoreSecrets, "apiserver_encryption": typ}))
	case in.Cluster.SecretsEncryption != "":
		res.Observations = append(res.Observations, observation(c, subject, "attested", map[string]any{"store": KeyStoreSecrets, "reason": in.Cluster.SecretsEncryption}))
	default:
		detail := map[string]any{"store": KeyStoreSecrets, "problem": "Secrets are not shown or attested to be encrypted at rest"}
		if typ != "" {
			detail["apiserver_encryption"] = typ
		}
		res.Findings = append(res.Findings, finding(c, "high", subject, detail))
	}
	if in.Mode == ModeSaaS {
		ns := DefaultPlatformNamespace
		if len(in.Scope.Namespaces) > 0 {
			ns = in.Scope.Namespaces[0]
		}
		_, _, err := in.Live.List(ctx, kube.ExternalSecrets, ns)
		switch {
		case errors.Is(err, kube.ErrNotFound):
			res.Findings = append(res.Findings, finding(c, "high", "keystore/external-secrets",
				map[string]any{"store": KeyStoreSecrets, "problem": "the External Secrets API is not served: the operator is not installed"}))
		case err != nil:
			return res, err
		default:
			res.Observations = append(res.Observations, observation(c, "keystore/external-secrets", "verified", map[string]any{"store": KeyStoreSecrets, "served": true}))
		}
	}
	return res, nil
}

// openBaoHealth asks OpenBao's /v1/sys/health (unauthenticated, read only):
// 200 active, 429 standby, 472/473 replication standbys are served; 501
// not initialized, 503 sealed are not.
func openBaoHealth(ctx context.Context, o ClusterOptions, ca []byte, u *url.URL) (string, string) {
	client, err := openBaoClient(o, ca)
	if err != nil {
		return "", "the OpenBao CA: " + err.Error()
	}
	hu := *u
	hu.Path, hu.RawQuery = strings.TrimSuffix(u.Path, "/")+"/v1/sys/health", ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, hu.String(), nil)
	if err != nil {
		return "", err.Error()
	}
	resp, err := client.Do(req) // #nosec G704 -- the decisions' key store address
	if err != nil {
		var cv *tls.CertificateVerificationError
		if errors.As(err, &cv) {
			return "", "TLS: the certificate does not verify: " + cv.Err.Error()
		}
		return "", "unreachable: " + err.Error()
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return "active", ""
	case http.StatusTooManyRequests, 472, 473:
		return "standby", ""
	case http.StatusNotImplemented:
		return "", "OpenBao is not initialized"
	case http.StatusServiceUnavailable:
		return "", "OpenBao is sealed"
	}
	return "", fmt.Sprintf("OpenBao's health answered %d", resp.StatusCode)
}

func openBaoClient(o ClusterOptions, ca []byte) (*http.Client, error) {
	if o.HTTPClient != nil {
		return o.HTTPClient(ca)
	}
	var pool *x509.CertPool
	if len(ca) > 0 {
		pool = x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			return nil, errors.New("no certificates in the CA")
		}
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}, Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// --- clock_skew --------------------------------------------------------------

// maxClockSkew is the profile's audit.max_clock_skew (an unknown profile:
// the strictest built-in's).
func maxClockSkew(profile string) time.Duration {
	strictest := time.Duration(0)
	for _, p := range settings.BuiltinProfiles() {
		d, ok := p.Settings[settings.KeyAuditMaxClockSkew].Default.(time.Duration)
		if !ok {
			continue
		}
		if p.ID == profile {
			return d
		}
		if strictest == 0 || d < strictest {
			strictest = d
		}
	}
	if strictest == 0 {
		strictest = 5 * time.Minute
	}
	return strictest
}

// runClockSkew: the API server's clock (its response's Date) is within
// audit.max_clock_skew of the installer's, allowing for the request's round
// trip and Date's one-second resolution, and no node's last heartbeat is
// later than the API server's time by more than that (a node clock ahead).
// Given the dependencies (T-15), the database's and the object store's
// clocks too (dependencyClocks).
func runClockSkew(ctx context.Context, in Input) (scanner.Result, error) {
	var res scanner.Result
	c := clockSkewCheck
	bound := in.Cluster.MaxClockSkew
	if bound <= 0 {
		bound = maxClockSkew(in.Profile)
	}
	vr, ok := in.Live.(versionReader)
	if !ok {
		return res, errors.New("the API server's time cannot be read")
	}
	now := in.Now
	if now == nil {
		now = time.Now
	}
	before := now()
	_, server, err := vr.ServerVersion(ctx)
	after := now()
	if err != nil {
		return res, err
	}
	if server.IsZero() {
		return res, errors.New("the API server's response carries no Date")
	}
	rtt := after.Sub(before)
	skew := server.Sub(before.Add(rtt / 2))
	tolerance := bound + rtt/2 + time.Second
	detail := map[string]any{"skew_seconds": int64(skew.Round(time.Second) / time.Second), "max_clock_skew": bound.String()}
	if skew > tolerance || -skew > tolerance {
		detail["problem"] = "the API server's clock differs from the installer's by more than audit.max_clock_skew"
		res.Findings = append(res.Findings, finding(c, "high", "clock/api-server", detail))
	} else {
		res.Observations = append(res.Observations, observation(c, "clock/api-server", "verified", detail))
	}
	nodes, err := listNodes(ctx, in.Reader)
	if err != nil {
		return res, err
	}
	for _, n := range nodes {
		for _, cond := range n.Status.Conditions {
			if cond.Type != "Ready" || cond.LastHeartbeatTime == "" {
				continue
			}
			hb, err := time.Parse(time.RFC3339, cond.LastHeartbeatTime)
			if err == nil && hb.Sub(server) > bound+time.Second {
				res.Findings = append(res.Findings, finding(c, "high", "node/"+n.Metadata.Name, map[string]any{"node": n.Metadata.Name,
					"heartbeat": cond.LastHeartbeatTime, "max_clock_skew": bound.String(),
					"problem": "the node's last heartbeat is later than the API server's time: its clock is ahead"}))
			}
		}
	}
	dc := dependencyClocks(ctx, in, bound, now)
	res.Findings, res.Observations = append(res.Findings, dc.Findings...), append(res.Observations, dc.Observations...)
	return res, nil
}
