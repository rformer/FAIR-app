package compliance

// F-014 T-29 (F-014-AC-45; design §3.13): the customer responsibility
// matrix, built from the same statements as the component definition it
// is published with, plus the bundled dependencies' shared
// responsibilities. For each control and deployment mode it says whether
// the provider, the customer or both are responsible, and the customer's
// part; it is written as JSON (fair.responsibility-matrix.v1), CSV, an
// accessible HTML page and a tagged PDF/UA-1 (internal/report). The same
// input gives the same files.

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rformer/fair-app/internal/oscal"
	"github.com/rformer/fair-app/internal/report"
)

// MatrixFormat is the JSON matrix's format.
const MatrixFormat = "fair.responsibility-matrix.v1"

// CatalogFile is the pinned catalog CatalogHref names, relative to the
// repository: the matrix takes the controls' titles from it.
const CatalogFile = "third_party/oscal/nist/sp800-53r5/NIST_SP-800-53_rev5_catalog.json"

// The matrix's responsibilities: a statement's shared is "both".
const (
	Both          = "both"
	NotApplicable = "not_applicable"
)

// MatrixFiles are the files the matrix is written as, in a release's
// directory and in the air-gap package's compliance/.
var MatrixFiles = []string{"responsibility-matrix.json", "responsibility-matrix.csv", "responsibility-matrix.html", "responsibility-matrix.pdf"}

// Matrix is the responsibility matrix.
type Matrix struct {
	Format              string            `json:"format"`
	Release             string            `json:"release"`
	Generated           time.Time         `json:"generated"` // the component definition's last-modified time
	ComponentDefinition MatrixComponent   `json:"component_definition"`
	Modes               []string          `json:"modes"`
	Controls            []MatrixControl   `json:"controls"`
	Dependencies        []MatrixDepSource `json:"dependencies"`
}

// MatrixComponent names the component definition the matrix belongs to.
type MatrixComponent struct {
	File          string `json:"file"` // component-definition.json
	UUID          string `json:"uuid"`
	ComponentUUID string `json:"component_uuid"`
	SHA256        string `json:"sha256"`
}

// MatrixDepSource is a bundled dependency, with what the customer's own
// service must meet when brought.
type MatrixDepSource struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Brought string `json:"brought"`
}

// MatrixControl is one control: the responsibility per mode over every
// entry, and the entries.
type MatrixControl struct {
	ID             string            `json:"id"`    // ac-2.1
	Label          string            `json:"label"` // AC-2(1)
	Title          string            `json:"title"`
	Responsibility map[string]string `json:"responsibility"` // provider, customer or both
	Entries        []MatrixEntry     `json:"entries"`
}

// MatrixEntry is one feature's statement, or one bundled dependency's
// part, for a control.
type MatrixEntry struct {
	Kind           string            `json:"kind"` // feature or dependency
	Source         string            `json:"source"`
	SourceTitle    string            `json:"source_title"`
	Responsibility map[string]string `json:"responsibility"` // provider, customer, both or not_applicable
	Customer       string            `json:"customer,omitempty"`
	Hardening      string            `json:"hardening,omitempty"`
}

// CatalogTitles reads the controls' titles (by OSCAL control id,
// enhancements included) from an OSCAL catalog.
func CatalogTitles(file string) (map[string]string, error) {
	b, err := os.ReadFile(file) // #nosec G304 -- the repository's pinned catalog
	if err != nil {
		return nil, err
	}
	type control struct {
		ID       string    `json:"id"`
		Title    string    `json:"title"`
		Controls []control `json:"controls"`
	}
	var doc struct {
		Catalog struct {
			Groups []struct {
				Controls []control `json:"controls"`
			} `json:"groups"`
		} `json:"catalog"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	titles := map[string]string{}
	var walk func([]control)
	walk = func(cs []control) {
		for _, c := range cs {
			titles[c.ID] = c.Title
			walk(c.Controls)
		}
	}
	for _, g := range doc.Catalog.Groups {
		walk(g.Controls)
	}
	if len(titles) == 0 {
		return nil, fmt.Errorf("%s: no controls", file)
	}
	return titles, nil
}

// Label is a control id as NIST writes it: ac-2.1 is AC-2(1).
func Label(id string) string {
	n, e, ok := strings.Cut(id, ".")
	if ok {
		return strings.ToUpper(n) + "(" + e + ")"
	}
	return strings.ToUpper(n)
}

func compareIDs(a, b string) int {
	key := func(id string) (string, int, int) {
		fam, rest, _ := strings.Cut(id, "-")
		n, e, _ := strings.Cut(rest, ".")
		ni, _ := strconv.Atoi(n)
		ei, _ := strconv.Atoi(e)
		return fam, ni, ei
	}
	af, an, ae := key(a)
	bf, bn, be := key(b)
	return cmp.Or(strings.Compare(af, bf), cmp.Compare(an, bn), cmp.Compare(ae, be))
}

func matrixValue(r string) string {
	if r == Shared {
		return Both
	}
	return r
}

// BuildMatrix builds the matrix of the component definition cd from the
// statements it was built from, which it checks (AC-45: the same
// statements): cd must be exactly what ComponentDefinition builds from
// features for its version and last-modified time, defining the platform
// component. Every control must be in the catalog's titles.
func BuildMatrix(cd []byte, features []*Statements, deps *Dependencies, titles map[string]string) (*Matrix, error) {
	doc, kind, err := oscal.Parse(cd)
	if err != nil {
		return nil, fmt.Errorf("compliance: not a component definition: %w", err)
	}
	if kind != oscal.ComponentDefinition {
		return nil, fmt.Errorf("compliance: a %v, not a component definition", kind)
	}
	m := doc.ComponentDefinition.Metadata
	again, err := ComponentDefinition(PlatformComponentUUID, m.Version, m.LastModified, features...)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(again, cd) {
		return nil, errors.New("compliance: the component definition was not built from these statements")
	}
	sum := sha256.Sum256(cd)
	out := &Matrix{
		Format: MatrixFormat, Release: m.Version, Generated: m.LastModified.UTC(), Modes: Modes,
		ComponentDefinition: MatrixComponent{File: "component-definition.json", UUID: doc.ComponentDefinition.UUID,
			ComponentUUID: PlatformComponentUUID, SHA256: hex.EncodeToString(sum[:])},
	}
	byID := map[string]*MatrixControl{}
	var errs []error
	entry := func(id string) *MatrixControl {
		c := byID[id]
		if c == nil {
			title, ok := titles[id]
			if !ok {
				errs = append(errs, fmt.Errorf("compliance: control %s is not in the catalog", id))
			}
			c = &MatrixControl{ID: id, Label: Label(id), Title: title}
			byID[id] = c
		}
		return c
	}
	for _, s := range features {
		for _, c := range s.Controls {
			r := map[string]string{}
			for _, mode := range Modes {
				r[mode] = matrixValue(c.Responsibility[mode])
			}
			mc := entry(c.ID)
			mc.Entries = append(mc.Entries, MatrixEntry{Kind: "feature", Source: s.Feature, SourceTitle: s.Title, Responsibility: r,
				Customer: oneLine(c.Customer)})
		}
	}
	if deps != nil {
		for _, d := range deps.Dependencies {
			out.Dependencies = append(out.Dependencies, MatrixDepSource{ID: d.ID, Title: d.Title, Brought: oneLine(d.Brought)})
			for _, c := range d.Controls {
				r := map[string]string{}
				for _, mode := range Modes {
					r[mode] = NotApplicable
				}
				for _, mode := range DependencyModes {
					r[mode] = matrixValue(c.Responsibility[mode])
				}
				mc := entry(c.ID)
				mc.Entries = append(mc.Entries, MatrixEntry{Kind: "dependency", Source: d.ID, SourceTitle: d.Title, Responsibility: r,
					Customer: oneLine(c.Customer), Hardening: oneLine(c.Hardening)})
			}
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	for _, c := range byID {
		c.Responsibility = map[string]string{}
		for _, mode := range Modes {
			c.Responsibility[mode] = summary(c.Entries, mode)
		}
		out.Controls = append(out.Controls, *c)
	}
	slices.SortFunc(out.Controls, func(a, b MatrixControl) int { return compareIDs(a.ID, b.ID) })
	return out, nil
}

// summary is a control's responsibility in a mode over its entries:
// provider or customer when every entry that applies says so, both
// otherwise.
func summary(entries []MatrixEntry, mode string) string {
	got := ""
	for _, e := range entries {
		r := e.Responsibility[mode]
		switch {
		case r == NotApplicable:
		case got == "":
			got = r
		case got != r:
			return Both
		}
	}
	if got == "" {
		return NotApplicable
	}
	return got
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

var modeTitles = map[string]string{"saas": "SaaS", "self-hosted": "Self-hosted", "air-gapped": "Air-gapped"}

var valueTitles = map[string]string{Provider: "Provider", Customer: "Customer", Both: "Both", NotApplicable: "Not applicable"}

// Files writes the matrix as MatrixFiles.
func (m *Matrix) Files() (map[string][]byte, error) {
	j, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	c, err := m.CSV()
	if err != nil {
		return nil, err
	}
	h, err := m.HTML()
	if err != nil {
		return nil, err
	}
	p, err := m.PDF()
	if err != nil {
		return nil, err
	}
	return map[string][]byte{MatrixFiles[0]: append(j, '\n'), MatrixFiles[1]: c, MatrixFiles[2]: h, MatrixFiles[3]: p}, nil
}

// CSV is one row per control (kind "control", the responsibility over its
// entries) followed by a row per entry.
func (m *Matrix) CSV() ([]byte, error) {
	cols := []string{"control", "title", "kind", "source", "source_title"}
	cols = append(cols, Modes...)
	cols = append(cols, "customer_part", "hardening")
	var rows [][]string
	for _, c := range m.Controls {
		row := []string{c.Label, c.Title, "control", "", ""}
		for _, mode := range Modes {
			row = append(row, c.Responsibility[mode])
		}
		rows = append(rows, append(row, "", ""))
		for _, e := range c.Entries {
			row := []string{c.Label, c.Title, e.Kind, e.Source, e.SourceTitle}
			for _, mode := range Modes {
				row = append(row, e.Responsibility[mode])
			}
			rows = append(rows, append(row, e.Customer, e.Hardening))
		}
	}
	return report.CSV(cols, rows)
}

func (m *Matrix) title() string {
	return "FAIR Risk Platform customer responsibility matrix, release " + m.Release
}

func (m *Matrix) intro() []string {
	return []string{
		"For each NIST SP 800-53 Rev 5 control the platform implements, and each deployment mode, whether the provider, the customer or both are responsible, and the customer's part. " +
			"In SaaS the provider is the vendor operating the platform; self-hosted and air-gapped, the provider is the platform as released and the customer operates it.",
		"Built from the control implementation statements of the component definition " + m.ComponentDefinition.File + " (UUID " + m.ComponentDefinition.UUID +
			", SHA-256 " + m.ComponentDefinition.SHA256 + "), defining the component " + m.ComponentDefinition.ComponentUUID + ".",
		"Bundled dependencies run only self-hosted and air-gapped (not applicable in SaaS); a customer who brings their own service in place of one takes on its part.",
	}
}

func (m *Matrix) entryCells(e MatrixEntry) []string {
	row := []string{e.Source + " " + e.SourceTitle}
	for _, mode := range Modes {
		row = append(row, valueTitles[e.Responsibility[mode]])
	}
	part := e.Customer
	if e.Hardening != "" {
		part = strings.TrimSpace(part + " Hardening: " + e.Hardening)
	}
	return append(row, cmp.Or(part, "None"))
}

// PDF is the matrix as a tagged PDF/UA-1 document.
func (m *Matrix) PDF() ([]byte, error) {
	d := report.Doc{Title: m.title(), Author: "FAIR Risk Platform release " + m.Release, Subject: "Customer responsibility matrix",
		Lang: "en-US", Created: m.Generated}
	d.Blocks = append(d.Blocks, report.Block{Kind: report.Heading, Level: 1, Text: m.title()})
	for _, p := range m.intro() {
		d.Blocks = append(d.Blocks, report.Block{Kind: report.Paragraph, Text: p})
	}
	summaryCols := []report.Column{{Title: "Control", Weight: 1}, {Title: "Title", Weight: 3}}
	for _, mode := range Modes {
		summaryCols = append(summaryCols, report.Column{Title: modeTitles[mode], Weight: 1})
	}
	var rows [][]string
	for _, c := range m.Controls {
		row := []string{c.Label, c.Title}
		for _, mode := range Modes {
			row = append(row, valueTitles[c.Responsibility[mode]])
		}
		rows = append(rows, row)
	}
	d.Blocks = append(d.Blocks, report.Block{Kind: report.Heading, Level: 2, Text: "Responsibility by control"},
		report.Block{Kind: report.TableBlock, Table: &report.Table{Caption: "Responsibility by control and deployment mode", Columns: summaryCols, Rows: rows, RowHeaders: true}})
	if len(m.Dependencies) > 0 {
		var items []string
		for _, dep := range m.Dependencies {
			items = append(items, dep.Title+": brought, "+dep.Brought)
		}
		d.Blocks = append(d.Blocks, report.Block{Kind: report.Heading, Level: 2, Text: "Bundled dependencies"},
			report.Block{Kind: report.List, Items: items})
	}
	d.Blocks = append(d.Blocks, report.Block{Kind: report.Heading, Level: 2, Text: "The customer's part, by control"})
	cols := []report.Column{{Title: "Source", Weight: 1.6}}
	for _, mode := range Modes {
		cols = append(cols, report.Column{Title: modeTitles[mode], Weight: 0.8})
	}
	cols = append(cols, report.Column{Title: "Customer's part", Weight: 5})
	for _, c := range m.Controls {
		var rows [][]string
		for _, e := range c.Entries {
			rows = append(rows, m.entryCells(e))
		}
		d.Blocks = append(d.Blocks, report.Block{Kind: report.Heading, Level: 3, Text: c.Label + " " + c.Title},
			report.Block{Kind: report.TableBlock, Table: &report.Table{Caption: c.Label + " by source", Columns: cols, Rows: rows, RowHeaders: true}})
	}
	return d.PDF()
}

var htmlPage = template.Must(template.New("matrix").Funcs(template.FuncMap{
	"mode":  func(m string) string { return modeTitles[m] },
	"value": func(v string) string { return valueTitles[v] },
}).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title>
<style>
body { font-family: system-ui, sans-serif; line-height: 1.5; color: #1a1a1a; background: #fff; margin: 0 auto; max-width: 75rem; padding: 1rem; }
table { border-collapse: collapse; width: 100%; margin: 0 0 1.5rem; }
caption { text-align: left; font-weight: 600; padding: 0.25rem 0; }
th, td { border: 1px solid #595959; padding: 0.3rem 0.5rem; text-align: left; vertical-align: top; }
thead th { background: #e8e8e8; }
a { color: #0b4f9c; }
a:focus, a:hover { outline: 2px solid #0b4f9c; }
.skip { position: absolute; left: -999px; }
.skip:focus { left: 1rem; top: 1rem; background: #fff; padding: 0.5rem; }
</style>
</head>
<body>
<a class="skip" href="#main">Skip to the matrix</a>
<main id="main">
<h1>{{.Title}}</h1>
{{range .Intro}}<p>{{.}}</p>
{{end}}<h2 id="summary">Responsibility by control</h2>
<table>
<caption>Responsibility by control and deployment mode</caption>
<thead><tr><th scope="col">Control</th><th scope="col">Title</th>{{range $.M.Modes}}<th scope="col">{{mode .}}</th>{{end}}</tr></thead>
<tbody>
{{range .M.Controls}}{{$c := .}}<tr><th scope="row"><a href="#{{.ID}}">{{.Label}}</a></th><td>{{.Title}}</td>{{range $.M.Modes}}<td>{{value (index $c.Responsibility .)}}</td>{{end}}</tr>
{{end}}</tbody>
</table>
{{if .M.Dependencies}}<h2 id="dependencies">Bundled dependencies</h2>
<ul>
{{range .M.Dependencies}}<li><strong>{{.Title}}</strong>: brought, {{.Brought}}</li>
{{end}}</ul>
{{end}}<h2 id="details">The customer's part, by control</h2>
{{range .M.Controls}}<section aria-labelledby="{{.ID}}">
<h3 id="{{.ID}}">{{.Label}} {{.Title}}</h3>
<table>
<caption>{{.Label}} by source</caption>
<thead><tr><th scope="col">Source</th>{{range $.M.Modes}}<th scope="col">{{mode .}}</th>{{end}}<th scope="col">Customer's part</th></tr></thead>
<tbody>
{{range .Entries}}{{$e := .}}<tr><th scope="row">{{.Source}} {{.SourceTitle}}</th>{{range $.M.Modes}}<td>{{value (index $e.Responsibility .)}}</td>{{end}}<td>{{if .Customer}}{{.Customer}}{{else}}None{{end}}{{if .Hardening}}<br><strong>Hardening:</strong> {{.Hardening}}{{end}}</td></tr>
{{end}}</tbody>
</table>
</section>
{{end}}</main>
</body>
</html>
`))

// HTML is the matrix as an accessible page: a language, a title, one h1,
// headings in order, tables with captions and header cells scoped to their
// columns and rows, a skip link, and no meaning carried by color alone.
func (m *Matrix) HTML() ([]byte, error) {
	var b bytes.Buffer
	if err := htmlPage.Execute(&b, map[string]any{"Title": m.title(), "Intro": m.intro(), "M": m}); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
