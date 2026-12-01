package cnpgpin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestCNPGPin: the vendored files are the manifest's, the CRDs are the
// ones it lists, and the release is the operator's the bundled PostgreSQL
// runs.
func TestCNPGPin(t *testing.T) {
	var m struct {
		Release string `json:"release"`
		Files   []struct {
			Path, SHA256 string
		} `json:"files"`
		CRDs []string `json:"crds"`
	}
	if err := json.Unmarshal(Manifest, &m); err != nil {
		t.Fatal(err)
	}
	for _, f := range m.Files {
		b, err := os.ReadFile(f.Path) // #nosec G304 -- the package's own files
		if err != nil {
			t.Fatal(err)
		}
		s := sha256.Sum256(b)
		if hex.EncodeToString(s[:]) != f.SHA256 {
			t.Errorf("%s: SHA-256 %x, the manifest says %s", f.Path, s, f.SHA256)
		}
	}
	var names []string
	for _, d := range strings.Split(string(CRDs), "\n---\n") {
		if !regexp.MustCompile(`(?m)^kind: CustomResourceDefinition$`).MatchString(d) {
			t.Errorf("a document that is no CustomResourceDefinition: %.80s", d)
		}
		names = append(names, regexp.MustCompile(`(?m)^  name: (\S+)$`).FindStringSubmatch(d)[1])
	}
	slices.Sort(names)
	if !slices.Equal(names, m.CRDs) {
		t.Errorf("CRDs %v, the manifest lists %v", names, m.CRDs)
	}
	op, err := os.ReadFile(filepath.Join("..", "..", "deploy", "bundled", "postgres", "operator.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(op), "ghcr.io/cloudnative-pg/cloudnative-pg:"+strings.TrimPrefix(m.Release, "v")+"@sha256:") {
		t.Errorf("the bundled operator is not CloudNativePG %s", m.Release)
	}
}
