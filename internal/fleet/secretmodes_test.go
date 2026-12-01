package fleet

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v3"
)

// maxSecretMode is the loosest mode a Secret volume may give its files:
// read for the owner and the pod's group (fsGroup), nothing for others
// (F-014 T-18b; design §3.6: TLS keys, passwords and keys alike).
const maxSecretMode = 0o440

// secretVolumeModes reports every Secret volume (and projected Secret
// source) under v whose files would be readable by others or writable:
// without a mode (Kubernetes' default is 0644) or with bits beyond 0440.
func secretVolumeModes(v any, where string, out *[]string) {
	switch x := v.(type) {
	case map[string]any:
		if vols, ok := x["volumes"].([]any); ok {
			for _, vol := range vols {
				m, _ := vol.(map[string]any)
				name, _ := m["name"].(string)
				if s, ok := m["secret"].(map[string]any); ok {
					// 0440 files are owned by root and the pod's fsGroup:
					// without one, the non-root containers could not read them.
					if _, pod := x["containers"]; pod && dig(x, "securityContext", "fsGroup") == nil && !runsAsRoot(x) {
						*out = append(*out, fmt.Sprintf("%s volume %s (Secret %v): the pod sets no fsGroup", where, name, s["secretName"]))
					}
					checkMode(s["defaultMode"], s["items"], fmt.Sprintf("%s volume %s (Secret %v)", where, name, s["secretName"]), out)
				}
				if p, ok := m["projected"].(map[string]any); ok {
					srcs, _ := p["sources"].([]any)
					for _, src := range srcs {
						if s, ok := src.(map[string]any)["secret"].(map[string]any); ok {
							checkMode(p["defaultMode"], s["items"], fmt.Sprintf("%s projected volume %s (Secret %v)", where, name, s["name"]), out)
						}
					}
				}
			}
		}
		for k, c := range x {
			if k != "volumes" {
				secretVolumeModes(c, where, out)
			}
		}
	case []any:
		for _, c := range x {
			secretVolumeModes(c, where, out)
		}
	}
}

// runsAsRoot: a pod running as root reads its files whatever their group.
func runsAsRoot(pod map[string]any) bool {
	u, ok := asMode(dig(pod, "securityContext", "runAsUser"))
	return ok && u == 0
}

func checkMode(def, items any, what string, out *[]string) {
	mode, ok := asMode(def)
	if !ok {
		*out = append(*out, what+": no defaultMode (Kubernetes gives 0644)")
	} else if mode&^maxSecretMode != 0 {
		*out = append(*out, fmt.Sprintf("%s: mode %#o is looser than 0440", what, mode))
	}
	list, _ := items.([]any)
	for _, it := range list {
		if m, ok := asMode(it.(map[string]any)["mode"]); ok && m&^maxSecretMode != 0 {
			*out = append(*out, fmt.Sprintf("%s: item mode %#o is looser than 0440", what, m))
		}
	}
}

func asMode(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), true
	}
	return 0, false
}

// TestSecretVolumesMode0440 (F-014 T-18b, AC-11; design §3.6): every Secret
// volume of the reference manifests (deploy/k8s with its key-store patches
// and hooks, deploy/bundled, deploy/observability) and of the chart's
// renders (each key store, brought and bundled) gives its files mode 0440
// or stricter, so a private key, a password or a token is never readable by
// other users of the node or the pod. Secret volumes holding only a CA
// certificate are held to the same rule (one rule, no list to keep).
func TestSecretVolumesMode0440(t *testing.T) {
	var bad []string
	for _, dir := range []string{"deploy/k8s", "deploy/bundled", "deploy/observability"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, "kustomization.yaml") {
				return err
			}
			b, err := os.ReadFile(p) // #nosec G304 G122 -- the repository's manifests
			if err != nil {
				return err
			}
			dec := yaml.NewDecoder(strings.NewReader(string(b)))
			for i := 0; ; i++ {
				var doc any
				if err := dec.Decode(&doc); err != nil {
					if err.Error() == "EOF" {
						break
					}
					return fmt.Errorf("%s: %w", p, err)
				}
				rel, _ := filepath.Rel(root, p)
				secretVolumeModes(doc, fmt.Sprintf("%s#%d", filepath.ToSlash(rel), i), &bad)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	chart := renderChart(t)
	vals, _ := exampleValues(t)
	for _, ks := range []string{KeyStoreSecrets, KeyStoreOpenBao} {
		for label, v := range map[string]map[string]any{"brought": vals, "bundled": allBundled(vals)} {
			v = cloneJSON(v)
			setPath(v, "keyStore.kind", ks)
			for k, o := range chartObjects(t, chart, v) {
				secretVolumeModes(o, "chart "+ks+" "+label+" "+k, &bad)
			}
		}
	}
	for _, b := range bad {
		t.Error(b)
	}
	// The rule itself: a volume without a mode, or 0644, is reported.
	var probe []string
	secretVolumeModes(map[string]any{"volumes": []any{map[string]any{"name": "a", "secret": map[string]any{"secretName": "x"}},
		map[string]any{"name": "b", "secret": map[string]any{"secretName": "y", "defaultMode": 0o644}}}}, "probe", &probe)
	if len(probe) != 2 {
		t.Fatalf("the check misses loose modes: %v", probe)
	}
}
