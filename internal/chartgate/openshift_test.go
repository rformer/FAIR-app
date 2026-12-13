package chartgate

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"helm.sh/helm/v4/pkg/chart/v2/loader"

	"github.com/rformer/fair-app/internal/fleet"
)

// F-014 T-33b (F-014-AC-05; design §3.17, D-OQ7): the chart on OpenShift.
// With platform.openshift every platform and bundled pod is admitted by
// the restricted-v2 SCC (fips-probe by its own SCC,
// deploy/k8s/openshift/fips-probe-scc.yaml), and F-015's checks find
// nothing in the render as it runs there: with the user and fsGroup the
// SCC assigns. Without the value restricted-v2 refuses the reference's
// fixed user IDs.

// sccUID is a user and group ID of the namespace's range, as OpenShift
// assigns them (openshift.io/sa.scc.uid-range).
const (
	sccUID      = 1000680000
	sccUIDRange = 10000
)

// scc is the part of a SecurityContextConstraints the emulation needs.
type scc struct {
	name     string
	hostPath bool // allowHostDirVolumePlugin
	idRange  bool // runAsUser MustRunAsRange and fsGroup MustRunAs (restricted-v2); else MustRunAsNonRoot and RunAsAny
}

var (
	restrictedV2 = scc{name: "restricted-v2", idRange: true}
	fipsProbeSCC = scc{name: "fair-fips-probe", hostPath: true}
)

// restrictedVolumes are restricted-v2's volume types.
var restrictedVolumes = []string{"configMap", "csi", "downwardAPI", "emptyDir", "ephemeral", "persistentVolumeClaim", "projected", "secret"}

func inRange(v any) bool {
	n, ok := v.(int64)
	if !ok {
		f, isFloat := v.(float64)
		if !isFloat {
			return false
		}
		n = int64(f)
	}
	return n >= sccUID && n < sccUID+sccUIDRange
}

// admit checks a pod spec against the SCC as OpenShift's admission does
// and returns its refusals; admitted, the spec gets what the SCC assigns
// (restricted-v2: the user of each container without one and the pod's
// fsGroup, from the range).
func (s scc) admit(spec map[string]any) []string {
	var out []string
	for _, h := range []string{"hostNetwork", "hostPID", "hostIPC"} {
		if spec[h] == true {
			out = append(out, h)
		}
	}
	vols, _ := spec["volumes"].([]any)
	for _, v := range vols {
		vm, _ := v.(map[string]any)
		for k := range vm {
			if k == "name" || slices.Contains(restrictedVolumes, k) || k == "hostPath" && s.hostPath {
				continue
			}
			out = append(out, fmt.Sprintf("volume %v: %s", vm["name"], k))
		}
	}
	psc, _ := spec["securityContext"].(map[string]any)
	if psc == nil {
		psc = map[string]any{}
		spec["securityContext"] = psc
	}
	ids := func(where string, sc map[string]any, fields ...string) {
		for _, f := range fields {
			v, ok := sc[f]
			switch {
			case !ok:
			case s.idRange && !inRange(v):
				out = append(out, fmt.Sprintf("%s %s %v outside the namespace's range", where, f, v))
			case !s.idRange && f == "runAsUser" && (v == float64(0) || v == int64(0)):
				out = append(out, where+" runs as root")
			}
		}
		if _, ok := sc["seLinuxOptions"]; ok {
			out = append(out, where+" seLinuxOptions (MustRunAs)")
		}
		if t, _ := dig(sc, "seccompProfile", "type").(string); t != "" && t != "RuntimeDefault" {
			out = append(out, where+" seccomp "+t)
		}
	}
	ids("pod", psc, "runAsUser", "runAsGroup", "fsGroup")
	var ctrs []map[string]any
	for _, k := range []string{"initContainers", "containers"} {
		l, _ := spec[k].([]any)
		for _, c := range l {
			cm, _ := c.(map[string]any)
			ctrs = append(ctrs, cm)
		}
	}
	for _, c := range ctrs {
		where := fmt.Sprintf("container %v", c["name"])
		sc, _ := c["securityContext"].(map[string]any)
		if sc == nil {
			out = append(out, where+": no security context")
			continue
		}
		ids(where, sc, "runAsUser", "runAsGroup")
		if sc["privileged"] == true {
			out = append(out, where+" privileged")
		}
		if sc["allowPrivilegeEscalation"] != false {
			out = append(out, where+" allows privilege escalation")
		}
		drop, _ := dig(sc, "capabilities", "drop").([]any)
		if !slices.Contains(drop, any("ALL")) {
			out = append(out, where+" does not drop ALL")
		}
		add, _ := dig(sc, "capabilities", "add").([]any)
		for _, a := range add {
			if a != "NET_BIND_SERVICE" {
				out = append(out, fmt.Sprintf("%s adds %v", where, a))
			}
		}
		_, own := sc["runAsUser"]
		_, pod := psc["runAsUser"]
		nonRoot := sc["runAsNonRoot"] == true || sc["runAsNonRoot"] == nil && psc["runAsNonRoot"] == true
		if !s.idRange && !own && !pod && !nonRoot {
			out = append(out, where+" neither runAsNonRoot nor a user (MustRunAsNonRoot)")
		}
	}
	if len(out) > 0 || !s.idRange {
		return out
	}
	if _, ok := psc["fsGroup"]; !ok {
		psc["fsGroup"] = int64(sccUID)
	}
	for _, c := range ctrs {
		sc := c["securityContext"].(map[string]any)
		if _, ok := sc["runAsUser"]; !ok {
			if _, ok := psc["runAsUser"]; !ok {
				sc["runAsUser"] = int64(sccUID)
			}
		}
	}
	return nil
}

// podSpec is a workload's pod template spec (nil for other objects).
func podSpec(o map[string]any) map[string]any {
	switch o["kind"] {
	case "Pod":
		s, _ := o["spec"].(map[string]any)
		return s
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job":
		s, _ := dig(o, "spec", "template", "spec").(map[string]any)
		return s
	case "CronJob":
		s, _ := dig(o, "spec", "jobTemplate", "spec", "template", "spec").(map[string]any)
		return s
	}
	return nil
}

// TestOpenShiftRender: every pod of the chart with every dependency
// bundled, both key stores and both modes is admitted by its SCC with
// platform.openshift and refused without it; admitted (IDs assigned), the
// render passes F-015's catalog; no security context names a user or group
// ID, and every other hardening setting stays.
func TestOpenShiftRender(t *testing.T) {
	imgs := releaseImages()
	chart := renderChart(t, imgs, true)
	o := options(t, chart, manifestFor(t, imgs, true))
	residue, err := readResidue(o.Residue)
	if err != nil {
		t.Fatal(err)
	}
	g := &gate{o: o, registry: fleet.DefaultRegistry, residue: residue}
	if err := g.prepare(); err != nil {
		t.Fatal(err)
	}
	defer g.close()
	ch, err := loader.Load(chart)
	if err != nil {
		t.Fatal(err)
	}
	for _, ks := range []string{fleet.KeyStoreSecrets, fleet.KeyStoreOpenBao} {
		for _, mode := range []string{"self-hosted", "air-gapped"} {
			for _, openshift := range []bool{false, true} {
				name := fmt.Sprintf("keyStore=%s mode=%s openshift=%v", ks, mode, openshift)
				vals := map[string]any{}
				for p, v := range BaseValues {
					setPath(vals, p, v)
				}
				on := map[string]bool{}
				setPath(vals, "keyStore.kind", ks)
				setPath(vals, "mode", mode)
				setPath(vals, "platform.openshift", openshift)
				setPath(vals, "scanner.enabled", true)
				setPath(vals, "fipsProbe.enabled", true)
				for _, b := range fleet.Bundled {
					setPath(vals, b.Value+".bundled", true)
					on[b.Value+".bundled"] = true
				}
				refused, objs, fs := g.render(ch, combination{name: name, values: vals, on: on})
				if refused || objs == nil || len(fs) > 0 {
					t.Fatalf("%s: refused %v, %d objects, %v", name, refused, len(objs), fs)
				}
				pods, refusals := 0, 0
				for _, obj := range objs {
					spec := podSpec(obj)
					if spec == nil {
						continue
					}
					pods++
					s := restrictedV2
					if ns, _ := dig(obj, "metadata", "namespace").(string); ns == ProbeNamespace {
						s = fipsProbeSCC
					}
					before := fmt.Sprint(spec)
					if openshift && strings.Contains(before, "runAsUser") || openshift && strings.Contains(before, "runAsGroup") || openshift && strings.Contains(before, "fsGroup") {
						t.Errorf("%s: %s names a user or group ID", name, objKey(obj))
					}
					problems := s.admit(spec)
					if openshift && len(problems) > 0 {
						t.Errorf("%s: %s refused by %s: %v", name, objKey(obj), s.name, problems)
					}
					if !openshift && len(problems) > 0 {
						refusals++
					}
				}
				if pods < 10 {
					t.Fatalf("%s: %d pods", name, pods)
				}
				if !openshift {
					if refusals == 0 {
						t.Errorf("%s: restricted-v2 admits the reference's fixed user IDs (the emulation checks nothing)", name)
					}
					continue
				}
				for _, f := range g.catalog(context.Background(), objs) {
					t.Errorf("%s: %s %s: %s", name, f.reason, f.subject, f.detail)
				}
			}
		}
	}
}

func objKey(o map[string]any) string {
	ns, _ := dig(o, "metadata", "namespace").(string)
	n, _ := dig(o, "metadata", "name").(string)
	return fmt.Sprintf("%v/%s/%s", o["kind"], ns, n)
}
