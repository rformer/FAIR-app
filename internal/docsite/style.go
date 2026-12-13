package docsite

import (
	"fmt"
	"math"
	"strconv"
)

// Palette is one colour scheme of the site.
type Palette struct {
	Name                       string
	Background, Text, Muted    string
	Link, CodeBackground, Rule string
}

// Palettes are the light and the dark scheme. Every text colour has a
// contrast of at least 4.5:1 with the backgrounds it is shown on
// (WCAG 2.1 1.4.3; TestDocsSite checks it with Contrast).
var Palettes = []Palette{
	{Name: "light", Background: "#ffffff", Text: "#1b1b1b", Muted: "#4d4d4d", Link: "#0b4fb3", CodeBackground: "#f1f3f5", Rule: "#8a8f96"},
	{Name: "dark", Background: "#121417", Text: "#e9eaec", Muted: "#b4b8bd", Link: "#8fbaff", CodeBackground: "#22262b", Rule: "#6b7178"},
}

// CSS is the site's stylesheet.
func CSS() string {
	l, d := Palettes[0], Palettes[1]
	vars := func(p Palette) string {
		return fmt.Sprintf("--bg: %s; --text: %s; --muted: %s; --link: %s; --code-bg: %s; --rule: %s;",
			p.Background, p.Text, p.Muted, p.Link, p.CodeBackground, p.Rule)
	}
	return `/* FAIR Risk Platform documentation: one stylesheet, no external resources. */
:root { ` + vars(l) + ` }
@media (prefers-color-scheme: dark) { :root { ` + vars(d) + ` } }
* { box-sizing: border-box; }
html { font-family: system-ui, -apple-system, "Segoe UI", Roboto, "Noto Sans", sans-serif; line-height: 1.6; }
body { margin: 0; background: var(--bg); color: var(--text); }
a { color: var(--link); text-decoration: underline; text-underline-offset: 0.15em; }
a:focus-visible, main:focus-visible, pre:focus-visible { outline: 3px solid var(--link); outline-offset: 2px; }
.skip { position: absolute; left: -10000px; top: 0; background: var(--bg); color: var(--link); padding: 0.5rem 1rem; }
.skip:focus { left: 0.5rem; top: 0.5rem; z-index: 1; }
header { border-bottom: 1px solid var(--rule); padding: 0.75rem 1.25rem; }
header .site { margin: 0 0 0.5rem; font-weight: 600; }
header .release { color: var(--muted); font-weight: 400; }
nav ul { list-style: none; margin: 0; padding: 0; display: flex; flex-wrap: wrap; gap: 0.25rem 1.25rem; }
nav a[aria-current] { font-weight: 700; }
main { max-width: 52rem; margin: 0 auto; padding: 1rem 1.25rem 3rem; overflow-wrap: anywhere; }
main:focus { outline: none; }
h1, h2, h3, h4 { line-height: 1.25; margin: 1.75em 0 0.5em; }
h1 { margin-top: 0.75em; }
code { font-family: ui-monospace, "Cascadia Mono", Consolas, "Noto Sans Mono", monospace; font-size: 0.92em; background: var(--code-bg); color: var(--text); padding: 0.05em 0.3em; border-radius: 3px; }
pre { background: var(--code-bg); color: var(--text); padding: 0.75rem 1rem; overflow-x: auto; border-radius: 4px; }
pre code { padding: 0; background: none; }
table { border-collapse: collapse; margin: 1rem 0; width: 100%; }
th, td { border: 1px solid var(--rule); padding: 0.35rem 0.5rem; text-align: left; vertical-align: top; }
th { background: var(--code-bg); }
blockquote { margin: 1rem 0; padding: 0.25rem 1rem; border-left: 4px solid var(--link); }
footer { border-top: 1px solid var(--rule); padding: 0.75rem 1.25rem; color: var(--muted); font-size: 0.9em; }
@media print { header nav, .skip { display: none; } a { color: inherit; } }
`
}

// Contrast is the WCAG 2.1 contrast ratio of two #rrggbb colours.
func Contrast(a, b string) (float64, error) {
	la, err := luminance(a)
	if err != nil {
		return 0, err
	}
	lb, err := luminance(b)
	if err != nil {
		return 0, err
	}
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05), nil
}

func luminance(hex string) (float64, error) {
	if len(hex) != 7 || hex[0] != '#' {
		return 0, fmt.Errorf("colour %q: not #rrggbb", hex)
	}
	var c [3]float64
	for i := range c {
		v, err := strconv.ParseUint(hex[1+2*i:3+2*i], 16, 8)
		if err != nil {
			return 0, fmt.Errorf("colour %q: %w", hex, err)
		}
		s := float64(v) / 255
		if s <= 0.04045 {
			c[i] = s / 12.92
		} else {
			c[i] = math.Pow((s+0.055)/1.055, 2.4)
		}
	}
	return 0.2126*c[0] + 0.7152*c[1] + 0.0722*c[2], nil
}
