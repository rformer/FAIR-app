package chartgate

import (
	"encoding/json"
	"fmt"
	"maps"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"helm.sh/helm/v4/pkg/chart/common"
	chartutil "helm.sh/helm/v4/pkg/chart/common/util"
	chart "helm.sh/helm/v4/pkg/chart/v2"
	"helm.sh/helm/v4/pkg/chart/v2/loader"
	"helm.sh/helm/v4/pkg/engine"

	"github.com/rformer/fair-app/internal/releasemanifest"
	"github.com/rformer/fair-app/internal/scanner/objreader"
)

// writeVerbs are the verbs that change the cluster or a subject's rights.
var writeVerbs = []string{"create", "update", "patch", "delete", "deletecollection", "escalate", "bind", "impersonate", "approve", "sign", "*"}

type rbacRule struct {
	APIGroups     []string `json:"apiGroups"`
	Resources     []string `json:"resources"`
	ResourceNames []string `json:"resourceNames"`
	Verbs         []string `json:"verbs"`
}

func rulesOf(t *testing.T, o map[string]any) []rbacRule {
	t.Helper()
	b, _ := json.Marshal(o["rules"])
	var rs []rbacRule
	if err := json.Unmarshal(b, &rs); err != nil {
		t.Fatal(err)
	}
	return rs
}

func writes(rs []rbacRule) []string {
	var out []string
	for _, r := range rs {
		for _, v := range r.Verbs {
			if slices.Contains(writeVerbs, v) {
				out = append(out, fmt.Sprintf("%s %v/%v", v, r.APIGroups, r.Resources))
			}
		}
	}
	return out
}

func annotation(o map[string]any, k string) string {
	s, _ := dig(o, "metadata", "annotations", k).(string)
	return s
}

func meta(o map[string]any) (kind, ns, name string) {
	kind, _ = o["kind"].(string)
	ns, _ = dig(o, "metadata", "namespace").(string)
	name, _ = dig(o, "metadata", "name").(string)
	return
}

// TestSTRIDEF014ClusterRights (F-014 design §7, "E: the installer or its
// hooks leave cluster-wide rights behind"; T-19): over every combination
// of the chart's switches and choices the schema allows (with what fairctl
// applies at cluster scope for the switched-on bundled dependencies):
//
//   - the hooks' RBAC (the in-cluster preflight's) is read-only (get and
//     list, or get by name on fair-install-decisions in its namespace,
//     F-014 T-18d), never names Secrets or a wildcard, and is deleted with the hook
//     whether it succeeds or fails (and before the next run's);
//   - the running platform holds no cluster-wide write rights: no
//     ClusterRoleBinding grants a ClusterRole with a write verb, and a
//     ClusterRole with one exists nowhere;
//   - the only namespaced write rights are the bundled PostgreSQL
//     operator's, confined to fair-data;
//   - the release manifest lists the hook's RBAC as optional "hook", hashed
//     like the rest (the gate's rbac rows compare them).
func TestSTRIDEF014ClusterRights(t *testing.T) {
	imgs := releaseImages()
	chart := renderChart(t, imgs, true)
	ch, err := loader.Load(chart)
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(ch.Schema, &schema); err != nil {
		t.Fatal(err)
	}
	switches, choices := map[string][]any{}, map[string][]any{}
	leaves(schema, "", switches, choices)
	res, err := readResidue(residue(t))
	if err != nil {
		t.Fatal(err)
	}
	combos := enumerate(BaseValues, slices.Sorted(maps.Keys(switches)), slices.Sorted(maps.Keys(choices)), switches, choices)
	var allowed []combination
	for _, c := range combos {
		vals, err := chartutil.CoalesceValues(ch, c.values)
		if err != nil {
			t.Fatal(err)
		}
		if chartutil.ValidateAgainstSchema(ch, vals) == nil {
			allowed = append(allowed, c) // else the schema refuses it
		}
	}
	// Rendered concurrently, each worker with its own chart (rendering is
	// not shared), as Check does: the combinations double with each switch.
	rendered, hookRBAC := 0, map[string]bool{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	jobs := make(chan combination)
	for range runtime.NumCPU() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			wch, err := loader.Load(chart)
			if err != nil {
				t.Error(err)
			}
			seen := map[string]bool{}
			n := 0
			for c := range jobs {
				if wch == nil {
					continue
				}
				for _, upgrade := range []bool{false, true} {
					problems, err := renderRights(t, wch, c, upgrade, res, seen)
					if err != nil {
						t.Errorf("%s: %v", c.name, err)
						continue
					}
					n++
					for _, p := range problems {
						t.Errorf("%s: %s", c.name, p)
					}
				}
			}
			mu.Lock()
			defer mu.Unlock()
			rendered += n
			for k := range seen {
				hookRBAC[k] = true
			}
		}()
	}
	for _, c := range allowed {
		jobs <- c
	}
	close(jobs)
	wg.Wait()
	if rendered == 0 {
		t.Fatal("no combination rendered")
	}
	for _, k := range []string{"ClusterRole//fair-preflight", "ClusterRoleBinding//fair-preflight", "ServiceAccount/fair-platform/fair-preflight",
		"Role/fair-platform/fair-preflight-decisions", "RoleBinding/fair-platform/fair-preflight-decisions"} {
		if !hookRBAC[k] {
			t.Errorf("no render holds the hook's %s", k)
		}
	}
	// The release manifest: the hook's RBAC is optional "hook".
	m := manifestFor(t, imgs, true)
	n := 0
	for _, e := range m.RBAC {
		if e.Name == "fair-preflight" || e.Name == "fair-preflight-decisions" {
			n++
			if e.Optional != releasemanifest.OptionalHook {
				t.Errorf("manifest %s: optional %q", e.Key(), e.Optional)
			}
		}
	}
	if n != 4 {
		t.Errorf("the manifest lists %d RBAC objects of the hook, want 4", n)
	}
	t.Logf("%d renders checked", rendered)
}

// renderRights renders one combination for install or upgrade and lists
// what in it breaks the rule (seen collects the hooks' RBAC).
func renderRights(t *testing.T, ch *chart.Chart, c combination, upgrade bool, res map[string][]map[string]any, seen map[string]bool) ([]string, error) {
	t.Helper()
	rv, err := chartutil.ToRenderValuesWithSchemaValidation(ch, c.values,
		common.ReleaseOptions{Name: "fair", Namespace: "fair-platform", IsInstall: !upgrade, IsUpgrade: upgrade}, nil, true)
	if err != nil {
		return nil, err
	}
	files, err := engine.Render(ch, rv)
	if err != nil {
		return nil, err
	}
	var objs []map[string]any
	for name, text := range files {
		if strings.HasSuffix(name, "NOTES.txt") {
			continue
		}
		docs, err := objreader.DecodeYAMLString(text)
		if err != nil {
			return nil, err
		}
		objs = append(objs, docs...)
	}
	for sw, docs := range res {
		if c.on[sw] {
			objs = append(objs, docs...)
		}
	}
	return clusterRights(t, objs, seen), nil
}

// clusterRights lists what in objs breaks the rule (hookRBAC collects the
// hooks' RBAC seen).
func clusterRights(t *testing.T, objs []map[string]any, hookRBAC map[string]bool) []string {
	t.Helper()
	var out []string
	fail := func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }
	clusterRoles := map[string]map[string]any{}
	for _, o := range objs {
		if kind, _, name := meta(o); kind == "ClusterRole" {
			clusterRoles[name] = o
		}
	}
	for _, o := range objs {
		kind, ns, name := meta(o)
		key := kind + "/" + ns + "/" + name
		hook := annotation(o, "helm.sh/hook") != ""
		switch kind {
		case "ClusterRole", "Role", "ClusterRoleBinding", "RoleBinding", "ServiceAccount":
		default:
			continue
		}
		if hook {
			if kind == "ServiceAccount" && name != "fair-preflight" {
				continue // the migration Job's identity: no RBAC of its own
			}
			hookRBAC[key] = true
			policy := strings.Split(annotation(o, "helm.sh/hook-delete-policy"), ",")
			for _, want := range []string{"before-hook-creation", "hook-succeeded", "hook-failed"} {
				if !slices.Contains(policy, want) {
					fail("hook %s is not deleted on %s (policy %v)", key, want, policy)
				}
			}
			if kind == "ClusterRole" || kind == "Role" {
				for _, r := range rulesOf(t, o) {
					// get and list; or get alone on named objects (the
					// one ConfigMap fair-install-decisions, F-014 T-18d).
					named := kind == "Role" && slices.Equal(r.Verbs, []string{"get"}) && len(r.ResourceNames) > 0
					if !slices.Equal(r.Verbs, []string{"get", "list"}) && !named {
						fail("hook %s verbs %v on %v", key, r.Verbs, r.Resources)
					}
					for _, x := range append(append(slices.Clone(r.Resources), r.APIGroups...), r.Verbs...) {
						if x == "*" || x == "secrets" || strings.Contains(x, "/") {
							fail("hook %s grants %q", key, x)
						}
					}
				}
			}
			continue
		}
		switch kind {
		case "ClusterRole":
			if w := writes(rulesOf(t, o)); len(w) > 0 {
				fail("ClusterRole %s holds write rights %v", name, w)
			}
		case "ClusterRoleBinding":
			ref, _ := dig(o, "roleRef", "name").(string)
			if cr, ok := clusterRoles[ref]; ok {
				if w := writes(rulesOf(t, cr)); len(w) > 0 {
					fail("ClusterRoleBinding %s grants cluster-wide writes %v", name, w)
				}
			} else {
				fail("ClusterRoleBinding %s binds %s, which the release does not define (a built-in role)", name, ref)
			}
		case "Role":
			if w := writes(rulesOf(t, o)); len(w) > 0 && ns != "fair-data" {
				fail("Role %s/%s holds write rights %v outside fair-data", ns, name, w)
			}
		case "RoleBinding":
			if dig(o, "roleRef", "kind") == "ClusterRole" {
				ref, _ := dig(o, "roleRef", "name").(string)
				cr, ok := clusterRoles[ref]
				if !ok || len(writes(rulesOf(t, cr))) > 0 && ns != "fair-data" {
					fail("RoleBinding %s/%s binds ClusterRole %s (writes outside fair-data, or a built-in role)", ns, name, ref)
				}
			}
		}
	}
	return out
}

// The rule refuses what it should: a written ClusterRole, a binding to a
// built-in role, write rights outside fair-data, a hook kept after it
// failed, a hook reading Secrets.
func TestClusterRightsRefuses(t *testing.T) {
	doc := func(y string) map[string]any {
		ds, err := objreader.DecodeYAMLString(y)
		if err != nil || len(ds) != 1 {
			t.Fatalf("%v %d", err, len(ds))
		}
		return ds[0]
	}
	hookAnn := "annotations: {helm.sh/hook: pre-install, helm.sh/hook-delete-policy: \"before-hook-creation,hook-succeeded,hook-failed\"}"
	for name, c := range map[string]struct {
		objs []string
		want string
	}{
		"write ClusterRole": {[]string{"kind: ClusterRole\nmetadata: {name: w}\nrules: [{apiGroups: [''], resources: [pods], verbs: [create]}]"}, "ClusterRole w holds write rights"},
		"built-in role":     {[]string{"kind: ClusterRoleBinding\nmetadata: {name: b}\nroleRef: {kind: ClusterRole, name: cluster-admin}"}, "does not define"},
		"write Role":        {[]string{"kind: Role\nmetadata: {name: r, namespace: fair-platform}\nrules: [{apiGroups: [''], resources: [configmaps], verbs: [update]}]"}, "outside fair-data"},
		"hook kept":         {[]string{"kind: ClusterRole\nmetadata: {name: h, annotations: {helm.sh/hook: pre-install, helm.sh/hook-delete-policy: before-hook-creation}}\nrules: []"}, "not deleted on hook-succeeded"},
		"hook secrets":      {[]string{"kind: ClusterRole\nmetadata: {name: h, " + hookAnn + "}\nrules: [{apiGroups: [''], resources: [secrets], verbs: [get, list]}]"}, "grants \"secrets\""},
		"hook named list":   {[]string{"kind: Role\nmetadata: {name: h, namespace: fair-platform, " + hookAnn + "}\nrules: [{apiGroups: [''], resources: [configmaps], resourceNames: [x], verbs: [get, watch]}]"}, "verbs [get watch]"},
		"hook unnamed get":  {[]string{"kind: Role\nmetadata: {name: h, namespace: fair-platform, " + hookAnn + "}\nrules: [{apiGroups: [''], resources: [configmaps], verbs: [get]}]"}, "verbs [get]"},
		"hook watch":        {[]string{"kind: ClusterRole\nmetadata: {name: h, " + hookAnn + "}\nrules: [{apiGroups: [''], resources: [pods], verbs: [get, list, watch]}]"}, "verbs [get list watch]"},
	} {
		var objs []map[string]any
		for _, y := range c.objs {
			objs = append(objs, doc(y))
		}
		got := clusterRights(t, objs, map[string]bool{})
		if !strings.Contains(strings.Join(got, "\n"), c.want) {
			t.Errorf("%s: %v, want %q", name, got, c.want)
		}
	}
}
