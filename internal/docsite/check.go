package docsite

import (
	"fmt"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"

	xhtml "golang.org/x/net/html"
)

// Check checks a built site (the link check and the template's
// accessibility rules) and returns every problem:
//   - every page: lang, a title, one h1 and one main landmark (id main), a
//     skip link to it first, labelled navigation, headings that never skip
//     a level going down, unique ids, no script, no style attribute,
//     images with text alternatives, tables with header cells;
//   - nothing loaded from another host (only a elements may name one);
//   - every link inside the site names an existing file and, with a
//     fragment, an id of that page.
func Check(dir string) []error {
	root := os.DirFS(dir)
	type pageInfo struct {
		ids   map[string]bool
		links []string // resolved, slash-separated, with fragment
	}
	pages := map[string]*pageInfo{}
	exists := map[string]bool{}
	var errs []error
	bad := func(p, format string, a ...any) {
		errs = append(errs, fmt.Errorf("%s: %s", p, fmt.Sprintf(format, a...)))
	}
	err := fs.WalkDir(root, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		exists[p] = true
		if !strings.HasSuffix(p, ".html") {
			return nil
		}
		f, err := root.Open(p)
		if err != nil {
			return err
		}
		doc, err := xhtml.Parse(f)
		_ = f.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		info := &pageInfo{ids: map[string]bool{}}
		pages[p] = info
		var h1, mains, titles, navs int
		last := 0
		firstLink := ""
		var walk func(n *xhtml.Node)
		walk = func(n *xhtml.Node) {
			if n.Type == xhtml.ElementNode {
				attr := map[string]string{}
				for _, a := range n.Attr {
					attr[a.Key] = a.Val
				}
				if id, ok := attr["id"]; ok {
					if info.ids[id] {
						bad(p, "duplicate id %q", id)
					}
					info.ids[id] = true
				}
				if _, ok := attr["style"]; ok {
					bad(p, "a style attribute on %s", n.Data)
				}
				switch n.Data {
				case "html":
					if attr["lang"] == "" {
						bad(p, "no lang on html")
					}
				case "title":
					titles++
					if strings.TrimSpace(textOf(n)) == "" {
						bad(p, "an empty title")
					}
				case "script", "iframe", "object", "embed":
					bad(p, "a %s element (the site needs none)", n.Data)
				case "main":
					mains++
					if attr["id"] != "main" {
						bad(p, "the main landmark's id is not main")
					}
				case "nav":
					navs++
					if attr["aria-label"] == "" {
						bad(p, "a nav without aria-label")
					}
				case "img":
					if _, ok := attr["alt"]; !ok {
						bad(p, "an image without alt")
					}
				case "table":
					if !hasDescendant(n, "th") {
						bad(p, "a table without header cells")
					}
				case "h1", "h2", "h3", "h4", "h5", "h6":
					level := int(n.Data[1] - '0')
					if level == 1 {
						h1++
					}
					if last > 0 && level > last+1 {
						bad(p, "heading %q is level %d after level %d", strings.TrimSpace(textOf(n)), level, last)
					}
					if strings.TrimSpace(textOf(n)) == "" {
						bad(p, "an empty heading")
					}
					last = level
				}
				for _, k := range []string{"src", "href", "srcset", "poster", "data"} {
					v, ok := attr[k]
					if !ok {
						continue
					}
					if n.Data == "a" && k == "href" {
						if firstLink == "" {
							firstLink = v
						}
						if strings.TrimSpace(textOf(n)) == "" && attr["aria-label"] == "" {
							bad(p, "a link without text (%s)", v)
						}
						if l, ok := resolve(p, v); ok {
							info.links = append(info.links, l)
						} else if !external(v) {
							bad(p, "link %q", v)
						}
						continue
					}
					if external(v) || strings.HasPrefix(v, "//") {
						bad(p, "%s loads %s from another host", n.Data, v)
						continue
					}
					if l, ok := resolve(p, v); ok {
						info.links = append(info.links, l)
					}
				}
			}
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				walk(c)
			}
		}
		walk(doc)
		if titles != 1 {
			bad(p, "%d title elements", titles)
		}
		if h1 != 1 {
			bad(p, "%d level-1 headings", h1)
		}
		if mains != 1 {
			bad(p, "%d main landmarks", mains)
		}
		if navs == 0 {
			bad(p, "no navigation")
		}
		if firstLink != "#main" {
			bad(p, "the first link is %q, not the skip link to #main", firstLink)
		}
		return nil
	})
	if err != nil {
		return append(errs, err)
	}
	for _, p := range slices.Sorted(maps.Keys(pages)) {
		for _, l := range pages[p].links {
			file, frag, _ := strings.Cut(l, "#")
			if !exists[file] {
				bad(p, "broken link to %s", l)
				continue
			}
			if frag != "" {
				target := pages[file]
				if target == nil || !target.ids[frag] {
					bad(p, "broken link to %s (no id %q there)", l, frag)
				}
			}
		}
	}
	return errs
}

// external reports a URL naming a scheme (another host, or mail).
func external(v string) bool {
	u, err := url.Parse(v)
	return err == nil && u.Scheme != ""
}

// resolve resolves a relative URL on a page to a site path with its
// fragment; false for external URLs.
func resolve(page, v string) (string, bool) {
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "" || u.Host != "" || strings.HasPrefix(v, "//") {
		return "", false
	}
	target := page
	if u.Path != "" {
		target = path.Join(path.Dir(page), u.Path)
		if strings.HasPrefix(target, "../") || target == ".." {
			return "", false
		}
	}
	if u.Fragment != "" {
		return target + "#" + u.Fragment, true
	}
	return target, true
}

func hasDescendant(n *xhtml.Node, tag string) bool {
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if c.Type == xhtml.ElementNode && c.Data == tag || hasDescendant(c, tag) {
			return true
		}
	}
	return false
}
