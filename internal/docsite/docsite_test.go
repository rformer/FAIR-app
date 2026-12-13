package docsite_test

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rformer/fair-app/internal/docsite"
)

const docs = "../../docs"

// TestDocsSite (F-014 T-31; AC-51, AC-53; design §3.15): the repository's
// docs/ builds into the offline site: a page per document, every link and
// anchor resolving, every page on the accessible template (Check), nothing
// loaded from another host, colours with 4.5:1 contrast in both schemes,
// and the same bytes from two builds.
func TestDocsSite(t *testing.T) {
	out := filepath.Join(t.TempDir(), "site")
	site, err := docsite.Build(docsite.Options{Src: docs, Out: out, Release: "v1.2.3"})
	if err != nil {
		t.Fatal(err)
	}
	pages := map[string]string{}
	for _, p := range site.Pages {
		pages[p.Path] = p.Title
	}
	err = filepath.WalkDir(docs, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".md") {
			return err
		}
		rel, _ := filepath.Rel(docs, p)
		if _, ok := pages[docsite.PagePath(filepath.ToSlash(rel))]; !ok {
			t.Errorf("%s has no page", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"index.html", "install/index.html", "install/preflight-checks.html", "install/hardening.html",
		"install/sizing.html", "security/verify.html", "operations/drills/index.html", "formats/index.html", docsite.Stylesheet} {
		if _, err := os.Stat(filepath.Join(out, filepath.FromSlash(want))); err != nil {
			t.Errorf("the site has no %s", want)
		}
	}
	if errs := docsite.Check(out); len(errs) > 0 {
		t.Errorf("the built site fails its checks: %v", errs)
	}
	err = filepath.WalkDir(out, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p) // #nosec G122 G304 -- the test's own output
		if err != nil {
			return err
		}
		if strings.HasSuffix(p, ".html") && !bytes.Contains(b, []byte("v1.2.3")) {
			t.Errorf("%s does not name the release", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	css := docsite.CSS()
	for _, s := range []string{"url(", "@import", "http:", "https:"} {
		if strings.Contains(css, s) {
			t.Errorf("the stylesheet holds %q (no external resources)", s)
		}
	}
	for _, p := range docsite.Palettes {
		for _, pair := range [][2]string{{p.Text, p.Background}, {p.Muted, p.Background}, {p.Link, p.Background},
			{p.Text, p.CodeBackground}, {p.Link, p.CodeBackground}, {p.Muted, p.CodeBackground}} {
			r, err := docsite.Contrast(pair[0], pair[1])
			if err != nil {
				t.Fatal(err)
			}
			if r < 4.5 {
				t.Errorf("%s: %s on %s has contrast %.2f, under 4.5", p.Name, pair[0], pair[1], r)
			}
		}
		// Focus outlines and table rules are non-text: 3:1 (1.4.11).
		for _, pair := range [][2]string{{p.Link, p.Background}, {p.Rule, p.Background}} {
			if r, _ := docsite.Contrast(pair[0], pair[1]); r < 3 {
				t.Errorf("%s: %s on %s has contrast %.2f, under 3", p.Name, pair[0], pair[1], r)
			}
		}
	}
	// Reproducible.
	again := filepath.Join(t.TempDir(), "site")
	if _, err := docsite.Build(docsite.Options{Src: docs, Out: again, Release: "v1.2.3"}); err != nil {
		t.Fatal(err)
	}
	if a, b := tree(t, out), tree(t, again); a != b {
		t.Error("two builds of the site differ")
	}
}

func tree(t *testing.T, dir string) string {
	t.Helper()
	var s strings.Builder
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p) // #nosec G122 G304 -- the test's own output
		rel, _ := filepath.Rel(dir, p)
		s.WriteString(rel + "\n" + string(b) + "\n")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return s.String()
}

func write(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil { // #nosec G301 -- a test's documentation
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil { // #nosec G306 -- a test's documentation
			t.Fatal(err)
		}
	}
}

// TestDocsSiteRefuses: a build fails on a broken link or anchor, a link
// outside the documentation, an image, or a page without one h1; Check
// finds scripts, external resources and skipped heading levels.
func TestDocsSiteRefuses(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"missing document": {"README.md": "# Home\n\n[x](install/nothing.md)\n"},
		"missing anchor":   {"README.md": "# Home\n\n[x](a.md#nowhere)\n", "a.md": "# A\n\n## Somewhere\n"},
		"outside":          {"README.md": "# Home\n\n[x](../specs/README.md)\n"},
		"image":            {"README.md": "# Home\n\n![a chart](chart.png)\n", "chart.png": "x"},
		"two h1":           {"README.md": "# Home\n\n# Again\n"},
		"no h1":            {"README.md": "## Home\n"},
		"skipped level":    {"README.md": "# Home\n\n### Deep\n"},
		"no home":          {"a.md": "# A\n"},
		"other scheme":     {"README.md": "# Home\n\n[x](file:///etc/passwd)\n"},
	} {
		t.Run(name, func(t *testing.T) {
			src := t.TempDir()
			write(t, src, files)
			if _, err := docsite.Build(docsite.Options{Src: src, Out: filepath.Join(t.TempDir(), "o")}); err == nil {
				t.Error("built")
			}
		})
	}
	src := t.TempDir()
	write(t, src, map[string]string{
		"README.md":             "# Home\n\nSee [the guide](install/guide.md#step-two_x), [the list](formats/) and [the schema](formats/a.schema.json).\n",
		"install/guide.md":      "# Guide\n\n## Step `two_x`\n\n```sh\nfairctl verify\n```\n\n| a | b |\n|---|---|\n| 1 | 2 |\n",
		"formats/a.schema.json": "{}",
	})
	out := filepath.Join(t.TempDir(), "o")
	if _, err := docsite.Build(docsite.Options{Src: src, Out: out}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(out, "install", "guide.html")) // #nosec G304 -- the test's own output
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`id="step-two_x"`, `<pre tabindex="0">`, `<th>a</th>`, `href="../style.css"`, `<a class="skip" href="#main">`} {
		if !bytes.Contains(b, []byte(want)) {
			t.Errorf("guide.html has no %s", want)
		}
	}
	home, _ := os.ReadFile(filepath.Join(out, "index.html")) // #nosec G304 -- the test's own output
	for _, want := range []string{`href="install/guide.html#step-two_x"`, `href="formats/index.html"`, `href="formats/a.schema.json"`} {
		if !bytes.Contains(home, []byte(want)) {
			t.Errorf("index.html has no %s", want)
		}
	}
	// Check over a tampered site.
	write(t, out, map[string]string{"install/guide.html": strings.Replace(string(b), "</main>", `<script src="https://cdn.example/x.js"></script><h4>x</h4><a href="nowhere.html">x</a></main>`, 1)})
	errs := docsite.Check(out)
	for _, want := range []string{"script", "another host", "level 4", "broken link"} {
		found := false
		for _, e := range errs {
			found = found || strings.Contains(e.Error(), want)
		}
		if !found {
			t.Errorf("Check does not report %q: %v", want, errs)
		}
	}
}
