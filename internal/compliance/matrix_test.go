package compliance

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rformer/fair-app/internal/report"
)

func repoDependencies(t *testing.T) *Dependencies {
	t.Helper()
	d, err := ReadDependencies(filepath.Join(root, DependenciesFile), root, false)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// F-014 T-29 (design §3.13, OQ17): compliance/dependencies.yaml lists every
// bundled dependency and passes its checks; the checks refuse what they
// should.
func TestDependencies(t *testing.T) {
	d := repoDependencies(t)
	if len(d.Dependencies) < 6 {
		t.Fatalf("%d dependencies", len(d.Dependencies))
	}
	b, err := os.ReadFile(filepath.Join(root, DependenciesFile))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		mutate func(*Dependencies)
		want   string
	}{
		"saas mode":        {func(d *Dependencies) { d.Dependencies[0].Controls[0].Responsibility["saas"] = Provider }, "exactly the modes"},
		"bad value":        {func(d *Dependencies) { d.Dependencies[0].Controls[0].Responsibility["air-gapped"] = "vendor" }, "air-gapped mode"},
		"no hardening":     {func(d *Dependencies) { d.Dependencies[0].Controls[0].Hardening = "" }, "no hardening guidance"},
		"no customer part": {func(d *Dependencies) { d.Dependencies[0].Controls[1].Customer = "" }, "without the customer's part"},
		"duplicate":        {func(d *Dependencies) { d.Dependencies = append(d.Dependencies, d.Dependencies[0]) }, "listed twice"},
		"unlisted":         {func(d *Dependencies) { d.Dependencies = d.Dependencies[1:] }, "deploy/bundled/postgres: a bundled dependency without"},
		"wrong dir":        {func(d *Dependencies) { d.Dependencies[0].Bundled = "deploy/bundled/nats" }, "bundled must be"},
		"missing evidence": {func(d *Dependencies) {
			d.Dependencies[0].Controls[0].Evidence.Tests = []string{"internal/fleet:TestNothing"}
		}, "evidence test"},
		"bad id": {func(d *Dependencies) { d.Dependencies[0].Controls[0].ID = "SC-8" }, "not an OSCAL control id"},
	} {
		x, err := LoadDependencies(b)
		if err != nil {
			t.Fatal(err)
		}
		c.mutate(x)
		if err := CheckDependencies(x, root); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	if _, err := LoadDependencies([]byte("title: x\nunknown: 1\n")); err == nil {
		t.Error("an unknown field was accepted")
	}
	if d.Status != Approved {
		if _, err := ReadDependencies(filepath.Join(root, DependenciesFile), root, true); err == nil || !strings.Contains(err.Error(), "signed-off") {
			t.Errorf("a release took a draft: %v", err)
		}
	}
}

func repoMatrix(t *testing.T) (*Matrix, []byte, []*Statements) {
	t.Helper()
	all, err := LoadDir(filepath.Join(root, StatementsDir), root, false)
	if err != nil {
		t.Fatal(err)
	}
	cd, err := ComponentDefinition(PlatformComponentUUID, "1.2.3", time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), all...)
	if err != nil {
		t.Fatal(err)
	}
	titles, err := CatalogTitles(filepath.Join(root, CatalogFile))
	if err != nil {
		t.Fatal(err)
	}
	m, err := BuildMatrix(cd, all, repoDependencies(t), titles)
	if err != nil {
		t.Fatal(err)
	}
	return m, cd, all
}

// F-014 T-29 (AC-45): the responsibility matrix of the repository's
// statements and dependencies: every stated control, per mode provider,
// customer or both, the customer's part; JSON, CSV, HTML and PDF/UA-1,
// deterministic; built only from the statements its component definition
// was built from. FAIR_PDF_OUT=<dir> writes the PDF for veraPDF (CI pdfua).
func TestResponsibilityMatrix(t *testing.T) {
	m, cd, all := repoMatrix(t)
	if m.Format != MatrixFormat || m.Release != "1.2.3" || m.ComponentDefinition.UUID != ComponentDefinitionUUID("1.2.3") ||
		m.ComponentDefinition.ComponentUUID != PlatformComponentUUID || len(m.ComponentDefinition.SHA256) != 64 {
		t.Fatalf("matrix head %+v", m.ComponentDefinition)
	}
	byID := map[string]MatrixControl{}
	for _, c := range m.Controls {
		byID[c.ID] = c
		depsOnly := true
		for _, e := range c.Entries {
			depsOnly = depsOnly && e.Kind == "dependency"
		}
		for _, mode := range Modes {
			switch r := c.Responsibility[mode]; {
			case r == Provider || r == Customer || r == Both:
			case r == NotApplicable && mode == "saas" && depsOnly:
			default:
				t.Fatalf("%s %s: %q", c.ID, mode, c.Responsibility[mode])
			}
		}
		if c.Title == "" || c.Label == "" {
			t.Fatalf("%s untitled", c.ID)
		}
	}
	n := 0
	for _, s := range all {
		for _, c := range s.Controls {
			n++
			mc, ok := byID[c.ID]
			if !ok {
				t.Fatalf("%s %s missing", s.Feature, c.ID)
			}
			found := false
			for _, e := range mc.Entries {
				if e.Kind == "feature" && e.Source == s.Feature {
					found = true
					if c.Responsibility["self-hosted"] == Shared && (e.Responsibility["self-hosted"] != Both || e.Customer == "") {
						t.Fatalf("%s %s: %+v", s.Feature, c.ID, e)
					}
				}
			}
			if !found {
				t.Fatalf("%s %s: no entry", s.Feature, c.ID)
			}
		}
	}
	if byID["ac-2"].Label != "AC-2" || Label("ac-2.1") != "AC-2(1)" {
		t.Fatal("labels")
	}
	deps := 0
	for _, c := range m.Controls {
		for _, e := range c.Entries {
			if e.Kind == "dependency" {
				deps++
				if e.Responsibility["saas"] != NotApplicable || e.Hardening == "" {
					t.Fatalf("%s %s: %+v", c.ID, e.Source, e)
				}
			}
		}
	}
	if deps == 0 {
		t.Fatal("no dependency entries")
	}

	// Summary: provider or customer only when every applicable entry says so.
	es := []MatrixEntry{{Responsibility: map[string]string{"saas": Provider}}, {Responsibility: map[string]string{"saas": NotApplicable}}}
	if summary(es, "saas") != Provider {
		t.Fatal("summary over not applicable")
	}
	es = append(es, MatrixEntry{Responsibility: map[string]string{"saas": Customer}})
	if summary(es, "saas") != Both {
		t.Fatal("summary of provider and customer")
	}

	files, err := m.Files()
	if err != nil {
		t.Fatal(err)
	}
	titles, err := CatalogTitles(filepath.Join(root, CatalogFile))
	if err != nil {
		t.Fatal(err)
	}
	again, err := BuildMatrix(cd, all, repoDependencies(t), titles)
	if err != nil {
		t.Fatal(err)
	}
	files2, err := again.Files()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range MatrixFiles {
		if len(files[f]) == 0 || !bytes.Equal(files[f], files2[f]) {
			t.Fatalf("%s empty or not deterministic", f)
		}
	}

	var back Matrix
	if err := json.Unmarshal(files["responsibility-matrix.json"], &back); err != nil || back.Format != MatrixFormat || len(back.Controls) != len(m.Controls) {
		t.Fatalf("json %v", err)
	}

	recs, err := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(files["responsibility-matrix.csv"], []byte("\xef\xbb\xbf")))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(recs[0], ",") != "control,title,kind,source,source_title,saas,self-hosted,air-gapped,customer_part,hardening" {
		t.Fatalf("csv header %v", recs[0])
	}
	controls := 0
	for _, r := range recs[1:] {
		if r[2] == "control" {
			controls++
		}
	}
	if controls != len(m.Controls) || len(recs)-1 != len(m.Controls)+n+deps {
		t.Fatalf("csv rows %d, controls %d", len(recs)-1, controls)
	}

	h := string(files["responsibility-matrix.html"])
	for _, want := range []string{`<html lang="en">`, "<title>FAIR Risk Platform customer responsibility matrix, release 1.2.3</title>",
		"<caption>Responsibility by control and deployment mode</caption>", `<th scope="col">Self-hosted</th>`, `<th scope="row"><a href="#ac-2">AC-2</a></th>`,
		`<h3 id="ac-2">AC-2 Account Management</h3>`, m.ComponentDefinition.SHA256, `<a class="skip" href="#main">`} {
		if !strings.Contains(h, want) {
			t.Errorf("the HTML lacks %q", want)
		}
	}
	if strings.Count(h, "<h1>") != 1 || strings.Contains(h, "<script") {
		t.Error("one h1 and no script")
	}

	pdf := files["responsibility-matrix.pdf"]
	for _, want := range []string{"/StructTreeRoot", "/MarkInfo", "pdfuaid:part"} {
		if !bytes.Contains(pdf, []byte(want)) {
			t.Errorf("the PDF lacks %s", want)
		}
	}
	text, err := report.Text(pdf, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"customer responsibility matrix", "AC-2", "Account Management", "PostgreSQL"} {
		if !strings.Contains(text, want) {
			t.Errorf("the PDF text lacks %q", want)
		}
	}
	var texts []string
	for _, c := range m.Controls {
		texts = append(texts, c.Title)
		for _, e := range c.Entries {
			texts = append(texts, e.Customer, e.Hardening, e.SourceTitle)
		}
	}
	if missing := report.Missing(texts...); len(missing) > 0 {
		t.Errorf("characters the fonts lack: %q", missing)
	}
	if dir := os.Getenv("FAIR_PDF_OUT"); dir != "" {
		if err := os.WriteFile(filepath.Join(dir, "responsibility-matrix.pdf"), pdf, 0o600); err != nil { // #nosec G703 -- a test output directory
			t.Fatal(err)
		}
	}

	// Built only from the statements of its component definition.
	if _, err := BuildMatrix(cd, all[1:], nil, map[string]string{}); err == nil || !strings.Contains(err.Error(), "not built from these statements") {
		t.Fatalf("other statements: %v", err)
	}
	tampered := bytes.Replace(cd, []byte(`"provider"`), []byte(`"customer"`), 1)
	if _, err := BuildMatrix(tampered, all, nil, titles); err == nil {
		t.Fatal("a changed component definition was accepted")
	}
	if _, err := BuildMatrix(cd, all, nil, map[string]string{"ac-2": "x"}); err == nil || !strings.Contains(err.Error(), "not in the catalog") {
		t.Fatalf("unknown control: %v", err)
	}
}
