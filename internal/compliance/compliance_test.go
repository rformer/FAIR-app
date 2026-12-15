package compliance

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rformer/fair-app/internal/oscal"
)

const root = "../.."

var platformComponent = PlatformComponentUUID

func load(t *testing.T, feature string) *Statements {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, "compliance", "statements", feature+".yaml")) // #nosec G304 -- the repository's own file
	if err != nil {
		t.Fatal(err)
	}
	s, err := Load(b)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// mapping is a feature's "## Control mapping" line, as OSCAL control ids.
func mapping(t *testing.T, dir string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, "specs", "features", dir, "requirements.md")) // #nosec G304 -- the repository's own file
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^## Control mapping[^\n]*\n([^\n]+)`).FindSubmatch(b)
	if m == nil {
		t.Fatal("no control mapping")
	}
	var out []string
	for _, c := range regexp.MustCompile(`\b([A-Z]{2})-(\d+)(?:\((\d+)\))?`).FindAllStringSubmatch(string(m[1]), -1) {
		id := strings.ToLower(c[1]) + "-" + c[2]
		if c[3] != "" {
			id += "." + c[3]
		}
		out = append(out, id)
	}
	return out
}

// F-015 T-38: the statements cover exactly F-015's control mapping, every
// claim's evidence exists, and they build a valid OSCAL component
// definition for the platform component.
func TestF015Statements(t *testing.T) { checkFeature(t, "F-015", "F-015-security-posture-profiles") }

// F-001 T-43: the same for F-001.
func TestF001Statements(t *testing.T) { checkFeature(t, "F-001", "F-001-identity-bu-rbac") }

// F-002 T-23: the same for F-002.
func TestF002Statements(t *testing.T) { checkFeature(t, "F-002", "F-002-audit-trail") }

func TestF003Statements(t *testing.T) { checkFeature(t, "F-003", "F-003-fair-data-model") }
func TestF004Statements(t *testing.T) { checkFeature(t, "F-004", "F-004-estimate-capture") }

func TestF005Statements(t *testing.T) { checkFeature(t, "F-005", "F-005-simulation-engine") }

func TestF006Statements(t *testing.T) { checkFeature(t, "F-006", "F-006-results-visualization") }

func TestF007Statements(t *testing.T) { checkFeature(t, "F-007", "F-007-risk-register") }

func TestF008Statements(t *testing.T) { checkFeature(t, "F-008", "F-008-risk-acceptance") }

func TestF009Statements(t *testing.T) { checkFeature(t, "F-009", "F-009-notifications") }

// F-010 T-20: F-010's statements.
func TestF010Statements(t *testing.T) { checkFeature(t, "F-010", "F-010-reporting-export") }

func TestF011Statements(t *testing.T) { checkFeature(t, "F-011", "F-011-integrations") }

func TestF013Statements(t *testing.T) { checkFeature(t, "F-013", "F-013-control-frameworks") }

func TestF012Statements(t *testing.T) { checkFeature(t, "F-012", "F-012-platform-engineering") }

// F-014 T-36: F-014's statements.
func TestF014Statements(t *testing.T) { checkFeature(t, "F-014", "F-014-distribution-installer") }

// The features build one valid component definition: one control
// implementation per feature, so a control both state (CM-6, CM-7) appears
// once in each.
func TestComponentDefinitionAllFeatures(t *testing.T) {
	f001, f002, f003, f004, f005, f006, f007, f008, f009, f010, f011, f012, f013, f015 := load(t, "F-001"), load(t, "F-002"), load(t, "F-003"), load(t, "F-004"), load(t, "F-005"), load(t, "F-006"),
		load(t, "F-007"), load(t, "F-008"), load(t, "F-009"), load(t, "F-010"), load(t, "F-011"), load(t, "F-012"), load(t, "F-013"), load(t, "F-015")
	b, err := ComponentDefinition(platformComponent, "0.1.0", time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC), f001, f002, f003, f004, f005, f006, f007, f008, f009, f010, f011, f012, f013, f015)
	if err != nil {
		t.Fatal(err)
	}
	doc, kind, err := oscal.Parse(b)
	if err != nil || kind != oscal.ComponentDefinition {
		t.Fatalf("%v %v", kind, err)
	}
	impls := *(*doc.ComponentDefinition.Components)[0].ControlImplementations
	if len(impls) != 14 {
		t.Fatalf("%d control implementations", len(impls))
	}
	n := 0
	for _, im := range impls {
		n += len(im.ImplementedRequirements)
	}
	if want := len(f001.Controls) + len(f002.Controls) + len(f003.Controls) + len(f004.Controls) + len(f005.Controls) + len(f006.Controls) + len(f007.Controls) + len(f008.Controls) + len(f009.Controls) + len(f010.Controls) + len(f011.Controls) + len(f012.Controls) + len(f013.Controls) + len(f015.Controls); n != want {
		t.Fatalf("%d implemented requirements, want %d", n, want)
	}
}

func checkFeature(t *testing.T, feature, dir string) {
	t.Helper()
	s := load(t, feature)
	if err := Check(s, root); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, c := range s.Controls {
		ids = append(ids, c.ID)
	}
	want := mapping(t, dir)
	slices.Sort(ids)
	slices.Sort(want)
	if !slices.Equal(ids, want) {
		t.Fatalf("stated %v\nmapping %v", ids, want)
	}

	b, err := ComponentDefinition(platformComponent, "0.1.0", time.Date(2026, 10, 28, 0, 0, 0, 0, time.UTC), s)
	if err != nil {
		t.Fatal(err)
	}
	doc, kind, err := oscal.Parse(b)
	if err != nil || kind != oscal.ComponentDefinition {
		t.Fatalf("%v %v", kind, err)
	}
	comps := *doc.ComponentDefinition.Components
	if len(comps) != 1 || comps[0].UUID != platformComponent {
		t.Fatalf("components %+v", comps)
	}
	impl := (*comps[0].ControlImplementations)[0]
	if len(impl.ImplementedRequirements) != len(want) || impl.Source != CatalogHref {
		t.Fatalf("%d implemented requirements from %s", len(impl.ImplementedRequirements), impl.Source)
	}
	again, _ := ComponentDefinition(platformComponent, "0.1.0", time.Date(2026, 10, 28, 0, 0, 0, 0, time.UTC), s)
	if !bytes.Equal(b, again) {
		t.Fatal("the component definition is not deterministic")
	}
}

func TestCheckRefuses(t *testing.T) {
	good := func() *Statements {
		s := &Statements{Feature: "F-X", Title: "x", Status: "draft"}
		c := Control{ID: "cm-2", Responsibility: map[string]string{"saas": Provider, "self-hosted": Shared, "air-gapped": Shared},
			Statement: "s", Customer: "c"}
		c.Evidence.Code = []string{"internal/compliance"}
		c.Evidence.Tests = []string{"internal/compliance:TestCheckRefuses"}
		s.Controls = []Control{c}
		return s
	}
	if err := Check(good(), root); err != nil {
		t.Fatalf("a good file refused: %v", err)
	}
	for name, c := range map[string]struct {
		mutate func(*Statements)
		want   string
	}{
		"bad id":           {func(s *Statements) { s.Controls[0].ID = "CM-2(2)" }, "not an OSCAL control id"},
		"duplicate":        {func(s *Statements) { s.Controls = append(s.Controls, s.Controls[0]) }, "stated twice"},
		"missing mode":     {func(s *Statements) { delete(s.Controls[0].Responsibility, "air-gapped") }, "air-gapped mode"},
		"unknown value":    {func(s *Statements) { s.Controls[0].Responsibility["saas"] = "vendor" }, "saas mode"},
		"no customer part": {func(s *Statements) { s.Controls[0].Customer = "" }, "without the customer's part"},
		"missing code":     {func(s *Statements) { s.Controls[0].Evidence.Code = []string{"internal/nowhere.go"} }, "does not exist"},
		"missing test":     {func(s *Statements) { s.Controls[0].Evidence.Tests = []string{"internal/compliance:TestNothing"} }, "evidence test"},
		"no statement":     {func(s *Statements) { s.Controls[0].Statement = " " }, "no statement"},
		"bad status":       {func(s *Statements) { s.Status = "final" }, "status"},
	} {
		s := good()
		c.mutate(s)
		if err := Check(s, root); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	if _, err := Load([]byte("feature: F-X\nunknown: 1\n")); err == nil {
		t.Error("an unknown field was accepted")
	}
}
