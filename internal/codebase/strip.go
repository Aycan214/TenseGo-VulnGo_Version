package codebase

import "strings"

type commentStyle struct {
	line      []string // line comment starters
	block     bool     // /* ... */
	backtick  bool     // `...` is a string (JS template, Go raw string)
	triple    bool     // """...""" and '''...''' (Python)
	singleStr bool     // '...' is a string
}

var styles = map[string]commentStyle{
	"js":        {line: []string{"//"}, block: true, backtick: true, singleStr: true},
	"ts":        {line: []string{"//"}, block: true, backtick: true, singleStr: true},
	"go":        {line: []string{"//"}, block: true, backtick: true},
	"java":      {line: []string{"//"}, block: true, singleStr: true},
	"kotlin":    {line: []string{"//"}, block: true, singleStr: true},
	"scala":     {line: []string{"//"}, block: true, singleStr: true},
	"cs":        {line: []string{"//"}, block: true, singleStr: true},
	"rust":      {line: []string{"//"}, block: true},
	"swift":     {line: []string{"//"}, block: true},
	"php":       {line: []string{"//", "#"}, block: true, singleStr: true},
	"py":        {line: []string{"#"}, triple: true, singleStr: true},
	"rb":        {line: []string{"#"}, singleStr: true},
	"sh":        {line: []string{"#"}, singleStr: true},
	"yaml":      {line: []string{"#"}, singleStr: true},
	"toml":      {line: []string{"#"}, singleStr: true},
	"docker":    {line: []string{"#"}},
	"env":       {line: []string{"#"}},
	"ini":       {line: []string{"#", ";"}},
	"sql":       {line: []string{"--"}, block: true, singleStr: true},
	"terraform": {line: []string{"#", "//"}, block: true},
}

// StripComments replaces comments with spaces, keeping newlines, so offsets
// and line numbers stay the same. String literals are kept: SQL and secrets
// live in strings. It is a lexer-free approximation (regular expression
// literals, heredocs and nested templates are not understood).
func StripComments(lang, src string) string {
	st, ok := styles[lang]
	if !ok {
		return src
	}
	b := []byte(src)
	n := len(b)
	blank := func(from, to int) {
		for k := from; k < to && k < n; k++ {
			if b[k] != '\n' && b[k] != '\r' {
				b[k] = ' '
			}
		}
	}
	for i := 0; i < n; {
		c := b[i]
		switch {
		case st.triple && i+2 < n && (c == '"' || c == '\'') && b[i+1] == c && b[i+2] == c:
			end := strings.Index(src[i+3:], string([]byte{c, c, c}))
			if end < 0 {
				return string(b)
			}
			i += 3 + end + 3
		case c == '"' || (c == '\'' && st.singleStr) || (c == '`' && st.backtick):
			i = skipString(src, i, c, lang == "go" && c == '`')
		case st.block && c == '/' && i+1 < n && b[i+1] == '*':
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				blank(i, n)
				return string(b)
			}
			blank(i, i+2+end+2)
			i += 2 + end + 2
		default:
			if starter := lineComment(src, i, st.line); starter {
				end := strings.IndexByte(src[i:], '\n')
				if end < 0 {
					end = n - i
				}
				blank(i, i+end)
				i += end
				continue
			}
			i++
		}
	}
	return string(b)
}

func lineComment(src string, i int, starters []string) bool {
	for _, s := range starters {
		if !strings.HasPrefix(src[i:], s) {
			continue
		}
		if s == "#" && i > 0 {
			// "#" starts a comment only at a word boundary (not in a URL
			// fragment or a CSS colour inside unquoted text).
			if p := src[i-1]; p != ' ' && p != '\t' && p != '\n' && p != ';' && p != '(' && p != '{' {
				return false
			}
		}
		if s == "//" && i > 0 && src[i-1] == ':' {
			return false // a URL such as https:// outside quotes
		}
		return true
	}
	return false
}

// skipString returns the index just past the string literal starting at i.
func skipString(src string, i int, quote byte, raw bool) int {
	n := len(src)
	for j := i + 1; j < n; j++ {
		switch src[j] {
		case '\\':
			if !raw {
				j++
			}
		case quote:
			return j + 1
		case '\n':
			if quote != '`' {
				return j // unterminated: stop at the end of the line
			}
		}
	}
	return n
}
