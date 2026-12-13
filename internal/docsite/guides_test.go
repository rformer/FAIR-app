package docsite_test

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/rformer/fair-app/internal/airgap"
	"github.com/rformer/fair-app/internal/fleet"
	"github.com/rformer/fair-app/internal/license"
	"github.com/rformer/fair-app/internal/preflight"
)

// The guides restate facts the code holds (F-014 T-31; AC-51; design
// §3.15). These tests keep them equal: a change to the code that a guide
// states fails here until the guide says the same.

func readDoc(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(docs, filepath.FromSlash(rel))) // #nosec G304 -- the repository's documentation
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

func readRepo(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(rel))) // #nosec G304 -- the repository's file
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestSizingGuide: the sizing guide states preflight.Sizing (the capacity
// check's minimums), the chart's database headroom, the engine's requests
// and the bundled dependencies' volumes as the manifests have them.
func TestSizingGuide(t *testing.T) {
	g := readDoc(t, "install/sizing.md")
	gib := func(bytes float64) string { return fmt.Sprintf("**%d GiB**", int64(bytes)>>30) }
	for what, want := range map[string]string{
		"the request share":             fmt.Sprintf("**%.0f%%**", preflight.Sizing.RequestShare*100),
		"the minimum audit quota":       gib(preflight.Sizing.MinAuditQuota),
		"the database beyond the quota": gib(preflight.Sizing.DatabaseBeyondAudit),
	} {
		if !strings.Contains(g, want) {
			t.Errorf("the sizing guide does not state %s as %s", what, want)
		}
	}
	if fleet.DatabaseHeadroomGiB<<30 != int64(preflight.Sizing.DatabaseBeyondAudit) {
		t.Errorf("the chart's database headroom %d GiB is not the sizing guide's", fleet.DatabaseHeadroomGiB)
	}
	// The engine's requests.
	m := regexp.MustCompile(`requests: \{ cpu: "?([0-9]+)"?, memory: ([0-9]+Gi) \}`).FindStringSubmatch(readRepo(t, "deploy/k8s/engine.yaml"))
	if m == nil {
		t.Fatal("deploy/k8s/engine.yaml: no engine requests")
	}
	if want := fmt.Sprintf("| `engine` (the simulation engine) | %s CPU, %s memory |", m[1], m[2]); !strings.Contains(g, want) {
		t.Errorf("the sizing guide does not state the engine's requests: %s", want)
	}
	// The bundled volumes.
	storage := regexp.MustCompile(`requests: \{ storage: ([0-9]+)Gi \}`)
	for file, row := range map[string]string{
		"deploy/bundled/nats/nats.yaml":              "| NATS | Three of **%s GiB** |",
		"deploy/bundled/openbao/openbao.yaml":        "| OpenBao | Three of **%s GiB** |",
		"deploy/bundled/object-store/versitygw.yaml": "one **%s GiB** volume",
	} {
		m := storage.FindStringSubmatch(readRepo(t, file))
		if m == nil {
			t.Fatalf("%s: no volume request", file)
		}
		if want := fmt.Sprintf(row, m[1]); !strings.Contains(g, want) {
			t.Errorf("the sizing guide does not state %s's volume: %s", file, want)
		}
	}
	for file, want := range map[string]string{
		"deploy/bundled/nats/nats.yaml":        "replicas: 3",
		"deploy/bundled/openbao/openbao.yaml":  "replicas: 3",
		"deploy/bundled/postgres/cluster.yaml": "instances: 3",
	} {
		if !strings.Contains(readRepo(t, file), want) {
			t.Errorf("%s no longer has %s, which the sizing guide states", file, want)
		}
	}
}

// TestDistributionGuides: a guide per distribution of platforms.json, and
// the upstream guide states the supported and tested versions.
func TestDistributionGuides(t *testing.T) {
	p, err := airgap.ParsePlatforms([]byte(readRepo(t, "deploy/platforms.json")))
	if err != nil {
		t.Fatal(err)
	}
	index := readDoc(t, "install/README.md")
	for _, d := range p.Distributions {
		rel := "distributions/" + d.Name + ".md"
		if _, err := os.Stat(filepath.Join(docs, "install", filepath.FromSlash(rel))); err != nil {
			t.Errorf("%s (%s) has no guide install/%s", d.Name, d.Title, rel)
		}
		if !strings.Contains(index, "("+rel+")") {
			t.Errorf("install/README.md does not link %s", rel)
		}
	}
	g := readDoc(t, "install/distributions/kubernetes.md")
	tested := strings.Join(p.Kubernetes.Tested[:len(p.Kubernetes.Tested)-1], ", ") + " and " + p.Kubernetes.Tested[len(p.Kubernetes.Tested)-1]
	for _, want := range []string{"Kubernetes " + p.Kubernetes.Minimum + " and later", "tested on " + tested + "."} {
		if !strings.Contains(g, want) {
			t.Errorf("the upstream Kubernetes guide does not say %q (platforms.json)", want)
		}
	}
}

// TestDependencyGuides: a guide per bundled dependency of the chart.
func TestDependencyGuides(t *testing.T) {
	index := readDoc(t, "install/README.md")
	for _, b := range fleet.Bundled {
		rel := "dependencies/" + b.Dir + ".md"
		if _, err := os.Stat(filepath.Join(docs, "install", filepath.FromSlash(rel))); err != nil {
			t.Errorf("bundled dependency %s has no guide install/%s", b.Dir, rel)
		}
		if !strings.Contains(index, "("+rel+")") {
			t.Errorf("install/README.md does not link %s", rel)
		}
	}
}

// TestHardeningChecklist: every checklist item has its fields, every
// check it names exists, and every preflight check verifies some item.
func TestHardeningChecklist(t *testing.T) {
	g := readDoc(t, "install/hardening.md")
	items := regexp.MustCompile(`(?m)^### (FAIR-[A-Z0-9]+-[0-9]{2}): `).FindAllStringSubmatchIndex(g, -1)
	if len(items) == 0 {
		t.Fatal("no checklist items")
	}
	ids := map[string]bool{}
	for _, c := range preflight.Checks() {
		ids[c.ID] = false
	}
	link := regexp.MustCompile(`\(preflight-checks\.md#([a-z0-9_]+)\)`)
	seen := map[string]bool{}
	for i, it := range items {
		end := len(g)
		if i+1 < len(items) {
			end = items[i+1][0]
		}
		body, name := g[it[0]:end], g[it[2]:it[3]]
		if seen[name] {
			t.Errorf("%s twice", name)
		}
		seen[name] = true
		for _, f := range []string{"- **Severity:** CAT ", "- **Check:** ", "- **Rule:** ", "- **Fix:** ", "- **Verified by:** "} {
			if !strings.Contains(body, f) {
				t.Errorf("%s has no %q", name, f)
			}
		}
		_, verified, _ := strings.Cut(body, "- **Verified by:** ")
		verified, _, _ = strings.Cut(verified, "\n")
		ms := link.FindAllStringSubmatch(verified, -1)
		if len(ms) == 0 && !strings.HasPrefix(verified, "Manual review") {
			t.Errorf("%s: verified by neither a check nor a manual review", name)
		}
		for _, m := range ms {
			if _, ok := ids[m[1]]; !ok {
				t.Errorf("%s names %s, not a preflight check", name, m[1])
			}
			ids[m[1]] = true
		}
	}
	for id, used := range ids {
		if !used {
			t.Errorf("preflight check %s verifies no checklist item", id)
		}
	}
}

// TestLicensingGuide: the licensing guide states the states' thresholds,
// the notices and exactly the operations the limited state refuses.
func TestLicensingGuide(t *testing.T) {
	g := readDoc(t, "install/licensing.md")
	for _, want := range []string{
		strconv.Itoa(license.ExpiringDays) + " days or fewer before `not_after`",
		"Up to " + strconv.Itoa(license.GraceDays) + " days after `not_after`",
		"More than " + strconv.Itoa(license.GraceDays) + " days after `not_after`",
	} {
		if !strings.Contains(g, want) {
			t.Errorf("the licensing guide does not say %q", want)
		}
	}
	var days []string
	for _, d := range license.NoticeDays {
		days = append(days, strconv.Itoa(d))
	}
	notice := "notified " + strings.Join(days[:len(days)-1], ", ") + " and " + days[len(days)-1] + " days before"
	if !strings.Contains(g, notice) {
		t.Errorf("the licensing guide does not say %q", notice)
	}
	var listed []string
	for _, m := range regexp.MustCompile("(?m)^\\| `POST ([^`]+)` \\|").FindAllStringSubmatch(g, -1) {
		listed = append(listed, m[1])
	}
	var gated []string
	for _, op := range license.GatedOperations {
		if op.Method != "POST" {
			t.Errorf("%s %s: the guide's table lists POST operations only", op.Method, op.Path)
		}
		gated = append(gated, op.Path)
	}
	if !slices.Equal(listed, gated) {
		t.Errorf("the licensing guide lists %v, the gate refuses %v", listed, gated)
	}
}
