package dbbootstrap

import (
	"fmt"
	"strings"
)

// Render substitutes psql variables in a script as psql does with -v: a
// :'name' becomes a quoted literal and a :"name" a quoted identifier. Text
// in string literals, quoted identifiers, dollar-quoted bodies and comments
// is left alone, and a :: cast is not a variable. The only meta-command
// accepted is \set ON_ERROR_STOP (dropped: the whole script runs as one
// transaction and stops at the first error); a bare :name, an unknown
// variable or any other meta-command is an error, never passed through.
// It returns the SQL and the variables it used.
func Render(script string, vars map[string]string) (string, map[string]bool, error) {
	var b strings.Builder
	used := map[string]bool{}
	s := script
	lineStart := true
	for i := 0; i < len(s); {
		c := s[i]
		if lineStart && c == '\\' {
			end := strings.IndexByte(s[i:], '\n')
			if end < 0 {
				end = len(s) - i
			}
			meta := strings.Fields(s[i : i+end])
			if len(meta) < 2 || meta[0] != `\set` || meta[1] != "ON_ERROR_STOP" {
				return "", nil, fmt.Errorf("dbbootstrap: meta-command %q is not supported", strings.TrimSpace(s[i:i+end]))
			}
			i += end
			continue
		}
		switch c {
		case '\n':
			lineStart = true
			b.WriteByte(c)
			i++
			continue
		case ' ', '\t', '\r':
			b.WriteByte(c)
			i++
			continue
		}
		lineStart = false
		switch {
		case c == '-' && i+1 < len(s) && s[i+1] == '-':
			end := strings.IndexByte(s[i:], '\n')
			if end < 0 {
				end = len(s) - i
			}
			b.WriteString(s[i : i+end])
			i += end
		case c == '/' && i+1 < len(s) && s[i+1] == '*':
			j, depth := i+2, 1
			for j < len(s) && depth > 0 {
				switch {
				case strings.HasPrefix(s[j:], "/*"):
					depth++
					j += 2
				case strings.HasPrefix(s[j:], "*/"):
					depth--
					j += 2
				default:
					j++
				}
			}
			if depth > 0 {
				return "", nil, fmt.Errorf("dbbootstrap: unterminated comment")
			}
			b.WriteString(s[i:j])
			i = j
		case c == '\'' || c == '"':
			j := quotedEnd(s, i, c)
			if j < 0 {
				return "", nil, fmt.Errorf("dbbootstrap: unterminated quoted text")
			}
			b.WriteString(s[i:j])
			i = j
		case c == '$':
			tag, ok := dollarTag(s[i:])
			if !ok {
				b.WriteByte(c)
				i++
				continue
			}
			end := strings.Index(s[i+len(tag):], tag)
			if end < 0 {
				return "", nil, fmt.Errorf("dbbootstrap: unterminated dollar-quoted text")
			}
			j := i + len(tag) + end + len(tag)
			b.WriteString(s[i:j])
			i = j
		case c == ':':
			switch {
			case i+1 < len(s) && s[i+1] == ':':
				b.WriteString("::")
				i += 2
			case i+1 < len(s) && (s[i+1] == '\'' || s[i+1] == '"'):
				q := s[i+1]
				end := strings.IndexByte(s[i+2:], q)
				if end < 0 {
					return "", nil, fmt.Errorf("dbbootstrap: unterminated variable reference")
				}
				name := s[i+2 : i+2+end]
				v, ok := vars[name]
				if !ok || !validName(name) {
					return "", nil, fmt.Errorf("dbbootstrap: variable %q is not set", name)
				}
				used[name] = true
				if q == '\'' {
					b.WriteString(QuoteLiteral(v))
				} else {
					b.WriteString(QuoteIdent(v))
				}
				i += 2 + end + 1
			case i+1 < len(s) && isNameStart(s[i+1]):
				return "", nil, fmt.Errorf("dbbootstrap: unquoted variable reference at byte %d (use :'name' or :\"name\")", i)
			default:
				b.WriteByte(c)
				i++
			}
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String(), used, nil
}

// quotedEnd is the index after the quote closing the one at i (a doubled
// quote continues the text), or -1.
func quotedEnd(s string, i int, q byte) int {
	for j := i + 1; j < len(s); j++ {
		if s[j] == q {
			if j+1 < len(s) && s[j+1] == q {
				j++
				continue
			}
			return j + 1
		}
	}
	return -1
}

// dollarTag returns the dollar-quote opening tag ($$ or $tag$) at the start
// of s.
func dollarTag(s string) (string, bool) {
	if len(s) < 2 {
		return "", false
	}
	if s[1] == '$' {
		return "$$", true
	}
	if !isNameStart(s[1]) {
		return "", false
	}
	for j := 2; j < len(s); j++ {
		switch {
		case s[j] == '$':
			return s[:j+1], true
		case isNameStart(s[j]) || (s[j] >= '0' && s[j] <= '9'):
		default:
			return "", false
		}
	}
	return "", false
}

func isNameStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func validName(n string) bool {
	if n == "" || !isNameStart(n[0]) {
		return false
	}
	for i := 1; i < len(n); i++ {
		if !isNameStart(n[i]) && (n[i] < '0' || n[i] > '9') {
			return false
		}
	}
	return true
}

// QuoteLiteral quotes s as a standard SQL string literal (PostgreSQL's
// standard_conforming_strings, on since 9.1).
func QuoteLiteral(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// QuoteIdent quotes s as an SQL identifier.
func QuoteIdent(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }
