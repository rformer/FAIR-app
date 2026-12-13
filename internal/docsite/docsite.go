// Package docsite builds the offline documentation site (F-014 T-31;
// AC-51, AC-53; design §3.15; ADR-019): `releasegen docs` turns docs/ into
// static HTML, versioned with the release, that the air-gap package holds
// in docs/.
//
// The site needs nothing from outside: no scripts, no fonts, no images or
// styles from another host; one stylesheet beside the pages. Every page
// has the same accessible template (WCAG 2.1 AA): the language, a title,
// a skip link to the main landmark, a header with the site navigation, one
// h1, headings in order, focusable code blocks, and colours whose contrast
// is at least 4.5:1 in the light and the dark scheme (Palettes).
//
// Pages: every Markdown file becomes an HTML file of the same name;
// README.md becomes its directory's index.html, and a directory without
// one gets a generated index listing its pages and files. Other files
// (JSON schemas) are copied as they are. Links between documents are
// rewritten to the pages (.md to .html, a directory to its index.html);
// a link outside docs/ or to a missing document or anchor fails the build
// (Check). Heading anchors follow GitHub's rule, so links that work in the
// repository work in the site.
//
// The Markdown renderer, goldmark, is linked only into releasegen
// (ADR-019; TestSDKLinkedOnlyIntoTools).
package docsite

import (
	"bytes"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/text"
	"github.com/yuin/goldmark/util"
	xhtml "golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// SiteName is the site's name in every page's header and title.
const SiteName = "FAIR Risk Platform documentation"

// Stylesheet is the site's one stylesheet, at its root.
const Stylesheet = "style.css"

// Options are Build's inputs.
type Options struct {
	// Src is the documentation directory (docs/).
	Src string
	// Out is the site directory (created; must not exist).
	Out string
	// Release names the release the site documents (vX.Y.Z, or "dev").
	Release string
}

// Page is one page of the site.
type Page struct {
	Path  string // slash-separated, relative to the site
	Title string
}

// Site is what Build wrote.
type Site struct {
	Pages []Page
	Files []string // copied as they are
}

// sectionTitles name the top-level directories in the navigation and in
// generated indexes.
var sectionTitles = map[string]string{
	"install":    "Installation",
	"operations": "Operations",
	"guides":     "User guides",
	"formats":    "Formats",
	"security":   "Security",
}

// sectionOrder is the navigation's order (other directories follow by
// name).
var sectionOrder = []string{"install", "operations", "guides", "formats", "security"}

// Build writes the site and checks it (Check).
func Build(o Options) (*Site, error) {
	if o.Src == "" || o.Out == "" {
		return nil, errors.New("docsite: the source and output directories are required")
	}
	if o.Release == "" {
		o.Release = "dev"
	}
	if _, err := os.Stat(o.Out); err == nil {
		return nil, fmt.Errorf("docsite: %s exists", o.Out)
	}
	srcFS := os.DirFS(o.Src)
	var docs, files []string
	dirs := map[string]bool{".": true}
	err := fs.WalkDir(srcFS, ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir():
			dirs[p] = true
		case !d.Type().IsRegular():
			return fmt.Errorf("docsite: %s is not a regular file", p)
		case strings.HasSuffix(p, ".md"):
			docs = append(docs, p)
		default:
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !slices.Contains(docs, "README.md") {
		return nil, errors.New("docsite: no README.md (the home page)")
	}
	b := &builder{o: o, src: srcFS, dirs: dirs, docs: map[string]bool{}}
	for _, d := range docs {
		b.docs[d] = true
	}
	var errs []error
	site := &Site{}
	titles := map[string]string{} // page path -> title
	for _, d := range docs {
		title, page, err := b.page(d)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out := PagePath(d)
		titles[out] = title
		site.Pages = append(site.Pages, Page{Path: out, Title: title})
		if err := b.write(out, page); err != nil {
			return nil, err
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	for _, f := range files {
		data, err := fs.ReadFile(srcFS, f)
		if err != nil {
			return nil, err
		}
		if err := b.write(f, data); err != nil {
			return nil, err
		}
		site.Files = append(site.Files, f)
	}
	// Generated indexes for directories without a README.
	for _, dir := range slices.Sorted(maps.Keys(dirs)) {
		if b.docs[path.Join(dir, "README.md")] {
			continue
		}
		idx := path.Join(dir, "index.html")
		title, page := b.listing(dir, titles, files)
		site.Pages = append(site.Pages, Page{Path: idx, Title: title})
		if err := b.write(idx, page); err != nil {
			return nil, err
		}
	}
	if err := b.write(Stylesheet, []byte(CSS())); err != nil {
		return nil, err
	}
	sort.Slice(site.Pages, func(i, j int) bool { return site.Pages[i].Path < site.Pages[j].Path })
	if errs := Check(o.Out); len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return site, nil
}

// PagePath is the site path of a document (slash-separated).
func PagePath(doc string) string {
	dir, base := path.Split(doc)
	if base == "README.md" {
		return dir + "index.html"
	}
	return dir + strings.TrimSuffix(base, ".md") + ".html"
}

type builder struct {
	o    Options
	src  fs.FS
	dirs map[string]bool
	docs map[string]bool
}

func (b *builder) write(rel string, data []byte) error {
	p := filepath.Join(b.o.Out, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil { // #nosec G301 -- public documentation
		return err
	}
	return os.WriteFile(p, data, 0o644) // #nosec G306 -- public documentation
}

// page renders one document.
func (b *builder) page(doc string) (string, []byte, error) {
	source, err := fs.ReadFile(b.src, doc)
	if err != nil {
		return "", nil, err
	}
	source = bytes.ReplaceAll(source, []byte("\r\n"), []byte("\n"))
	md := goldmark.New(
		goldmark.WithExtensions(
			// GFM, with table alignment as attributes (no style attributes).
			extension.NewTable(extension.WithTableCellAlignMethod(extension.TableCellAlignAttribute)),
			extension.Strikethrough, extension.Linkify, extension.TaskList),
		goldmark.WithParserOptions(parser.WithAutoHeadingID()),
	)
	ctx := parser.NewContext(parser.WithIDs(&githubIDs{seen: map[string]int{}}))
	root := md.Parser().Parse(text.NewReader(source), parser.WithContext(ctx))
	var errs []error
	_ = ast.Walk(root, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if l, ok := n.(*ast.Link); ok && entering {
			dest, err := b.rewrite(doc, string(l.Destination))
			if err != nil {
				errs = append(errs, fmt.Errorf("docsite: %s: %w", doc, err))
			}
			l.Destination = []byte(dest)
		}
		if im, ok := n.(*ast.Image); ok && entering {
			errs = append(errs, fmt.Errorf("docsite: %s: image %s (the site has no images; describe it in text)", doc, im.Destination))
		}
		return ast.WalkContinue, nil
	})
	if err := errors.Join(errs...); err != nil {
		return "", nil, err
	}
	var body bytes.Buffer
	if err := md.Renderer().Render(&body, source, root); err != nil {
		return "", nil, err
	}
	content := strings.ReplaceAll(body.String(), "<pre>", `<pre tabindex="0">`)
	title, err := firstH1(content)
	if err != nil {
		return "", nil, fmt.Errorf("docsite: %s: %w", doc, err)
	}
	return title, b.wrap(PagePath(doc), title, content), nil
}

// rewrite maps a link in a document to the site.
func (b *builder) rewrite(doc, dest string) (string, error) {
	if dest == "" || strings.HasPrefix(dest, "#") {
		return dest, nil
	}
	if i := strings.Index(dest, ":"); i > 0 && !strings.ContainsAny(dest[:i], "/.#") {
		scheme := strings.ToLower(dest[:i])
		if scheme == "http" || scheme == "https" || scheme == "mailto" {
			return dest, nil
		}
		return "", fmt.Errorf("link %s: scheme %s", dest, scheme)
	}
	target, frag, _ := strings.Cut(dest, "#")
	if frag != "" {
		frag = "#" + frag
	}
	if strings.HasPrefix(target, "/") {
		return "", fmt.Errorf("link %s: an absolute path", dest)
	}
	joined := path.Join(path.Dir(doc), target)
	if joined == ".." || strings.HasPrefix(joined, "../") {
		return "", fmt.Errorf("link %s: outside the documentation (name the repository path in text instead)", dest)
	}
	from := path.Dir(PagePath(doc))
	switch {
	case b.dirs[joined]:
		return relTo(from, path.Join(joined, "index.html")) + frag, nil
	case strings.HasSuffix(joined, ".md"):
		if !b.docs[joined] {
			return "", fmt.Errorf("link %s: no document %s", dest, joined)
		}
		return relTo(from, PagePath(joined)) + frag, nil
	}
	if _, err := fs.Stat(b.src, joined); err != nil {
		return "", fmt.Errorf("link %s: no file %s", dest, joined)
	}
	return relTo(from, joined) + frag, nil
}

// relTo is the relative URL from a directory of the site to a path.
func relTo(fromDir, to string) string {
	if fromDir == "." {
		return to
	}
	up := strings.Repeat("../", strings.Count(fromDir, "/")+1)
	return up + to
}

// rootOf is the relative URL of the site's root from a page.
func rootOf(page string) string {
	n := strings.Count(page, "/")
	if n == 0 {
		return ""
	}
	return strings.Repeat("../", n)
}

// sections are the navigation's top-level directories, in order.
func (b *builder) sections() []string {
	var out []string
	for _, s := range sectionOrder {
		if b.dirs[s] {
			out = append(out, s)
		}
	}
	for _, d := range slices.Sorted(maps.Keys(b.dirs)) {
		if d != "." && !strings.Contains(d, "/") && !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	return out
}

func sectionTitle(dir string) string {
	if t, ok := sectionTitles[dir]; ok {
		return t
	}
	base := path.Base(dir)
	return strings.ToUpper(base[:1]) + strings.ReplaceAll(base[1:], "-", " ")
}

// wrap puts a page's content into the template.
func (b *builder) wrap(page, title, content string) []byte {
	root := rootOf(page)
	var s strings.Builder
	s.WriteString("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n")
	s.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta name=\"color-scheme\" content=\"light dark\">\n")
	fmt.Fprintf(&s, "<title>%s - %s %s</title>\n", html.EscapeString(title), SiteName, html.EscapeString(b.o.Release))
	fmt.Fprintf(&s, "<link rel=\"stylesheet\" href=\"%s%s\">\n</head>\n<body>\n", root, Stylesheet)
	s.WriteString("<a class=\"skip\" href=\"#main\">Skip to content</a>\n<header>\n")
	fmt.Fprintf(&s, "<p class=\"site\"><a href=\"%sindex.html\">%s</a> <span class=\"release\">%s</span></p>\n", root, SiteName, html.EscapeString(b.o.Release))
	s.WriteString("<nav aria-label=\"Sections\">\n<ul>\n")
	current := strings.SplitN(page, "/", 2)[0]
	for _, sec := range b.sections() {
		attr := ""
		if sec == current && strings.Contains(page, "/") {
			attr = " aria-current=\"page\""
			if page != sec+"/index.html" {
				attr = " aria-current=\"true\""
			}
		}
		fmt.Fprintf(&s, "<li><a href=\"%s%s/index.html\"%s>%s</a></li>\n", root, sec, attr, sectionTitle(sec))
	}
	s.WriteString("</ul>\n</nav>\n</header>\n<main id=\"main\" tabindex=\"-1\">\n")
	s.WriteString(content)
	s.WriteString("</main>\n<footer>\n")
	fmt.Fprintf(&s, "<p>FAIR Risk Platform %s. This documentation is versioned with the release and needs no network connection.</p>\n", html.EscapeString(b.o.Release))
	s.WriteString("</footer>\n</body>\n</html>\n")
	return []byte(s.String())
}

// listing is a generated index of a directory without a README.
func (b *builder) listing(dir string, titles map[string]string, files []string) (string, []byte) {
	title := sectionTitle(dir)
	if dir == "." {
		title = SiteName
	}
	idx := path.Join(dir, "index.html")
	from := path.Dir(idx)
	var c strings.Builder
	fmt.Fprintf(&c, "<h1>%s</h1>\n", html.EscapeString(title))
	var pages, subdirs, others []string
	for p := range titles {
		if path.Dir(p) == dir && p != idx {
			pages = append(pages, p)
		}
	}
	for d := range b.dirs {
		if d != "." && path.Dir(d) == dir {
			subdirs = append(subdirs, d)
		}
	}
	for _, f := range files {
		if path.Dir(f) == dir {
			others = append(others, f)
		}
	}
	sort.Slice(pages, func(i, j int) bool { return titles[pages[i]] < titles[pages[j]] })
	list := func(heading string, items []string, label func(string) string) {
		if len(items) == 0 {
			return
		}
		fmt.Fprintf(&c, "<h2>%s</h2>\n<ul>\n", heading)
		for _, it := range items {
			target := it
			if b.dirs[it] {
				target = path.Join(it, "index.html")
			}
			fmt.Fprintf(&c, "<li><a href=\"%s\">%s</a></li>\n", html.EscapeString(relTo(from, target)), html.EscapeString(label(it)))
		}
		c.WriteString("</ul>\n")
	}
	list("Pages", pages, func(p string) string { return titles[p] })
	slices.Sort(subdirs)
	list("Sections", subdirs, sectionTitle)
	slices.Sort(others)
	list("Files", others, path.Base)
	return title, b.wrap(idx, title, c.String())
}

// firstH1 returns the text of the page's one h1.
func firstH1(content string) (string, error) {
	nodes, err := xhtml.ParseFragment(strings.NewReader(content), &xhtml.Node{Type: xhtml.ElementNode, Data: "body", DataAtom: atom.Body})
	if err != nil {
		return "", err
	}
	var titles []string
	var walk func(n *xhtml.Node)
	walk = func(n *xhtml.Node) {
		if n.Type == xhtml.ElementNode && n.Data == "h1" {
			titles = append(titles, strings.TrimSpace(textOf(n)))
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	for _, n := range nodes {
		walk(n)
	}
	if len(titles) != 1 || titles[0] == "" {
		return "", fmt.Errorf("a page needs exactly one level-1 heading (has %d)", len(titles))
	}
	return titles[0], nil
}

func textOf(n *xhtml.Node) string {
	if n.Type == xhtml.TextNode {
		return n.Data
	}
	var s strings.Builder
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		s.WriteString(textOf(c))
	}
	return s.String()
}

// githubIDs generate heading anchors as GitHub does, so links that work in
// the repository work in the site: the heading's text in lower case,
// punctuation removed but hyphens and underscores, spaces as hyphens;
// repeats get -1, -2.
type githubIDs struct{ seen map[string]int }

func (g *githubIDs) Generate(value []byte, _ ast.NodeKind) []byte {
	var s strings.Builder
	for _, r := range headingText(string(util.TrimRightSpace(util.TrimLeftSpace(value)))) {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_':
			s.WriteRune(unicode.ToLower(r))
		case r == ' ':
			s.WriteByte('-')
		}
	}
	id := s.String()
	if id == "" {
		id = "section"
	}
	n, ok := g.seen[id]
	g.seen[id] = n + 1
	if ok {
		id = fmt.Sprintf("%s-%d", id, n)
		g.seen[id]++
	}
	return []byte(id)
}

func (g *githubIDs) Put(value []byte) { g.seen[string(value)]++ }

// headingText drops a heading line's Markdown: links keep their text, code
// and emphasis markers go.
func headingText(line string) string {
	var s strings.Builder
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == ']' && i+1 < len(line) && line[i+1] == '(' {
			if j := strings.IndexByte(line[i:], ')'); j > 0 {
				i += j
				continue
			}
		}
		if c == '[' || c == ']' || c == '`' || c == '*' {
			continue
		}
		s.WriteByte(c)
	}
	return s.String()
}
