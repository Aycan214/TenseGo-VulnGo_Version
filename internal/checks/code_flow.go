package checks

import (
	"regexp"
	"strings"

	"github.com/Errtu0/vulngo/internal/codebase"
)

// Light flow analysis: inside one function, follow request data from where
// it enters (req.query, request.args, $_GET, r.FormValue, ...) through local
// variables to a dangerous call. It is not whole-program taint tracking: data
// passed through other functions or files is not followed. In exchange it is
// fast, needs no compiler and works the same in every language listed here.

// userInput matches expressions that carry data from the request (or, in the
// browser, from the URL and messages), per language.
var userInput = map[string]*regexp.Regexp{
	"js":   regexp.MustCompile(`\breq\.(?:query|body|params|headers|cookies|url)\b|\brequest\.(?:query|body|params|url)\b|\bctx\.(?:query|params|request\.body)\b|\bsearchParams\.get\(|\bnew URLSearchParams\(|\blocation\.(?:hash|search|href)\b|\bdocument\.(?:URL|documentURI|referrer|cookie)\b|\bwindow\.name\b|\b(?:event|e|msg|message)\.data\b|\bformData\.get\(|\brouter\.query\b|\buseSearchParams\(`),
	"py":   regexp.MustCompile(`\brequest\.(?:args|form|values|json|data|files|cookies|headers|GET|POST|COOKIES|body|query_params|path_params)\b|\brequest\.get_json\(`),
	"php":  regexp.MustCompile(`\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\$_SERVER\[['"](?:HTTP_\w+|QUERY_STRING|REQUEST_URI|PATH_INFO)['"]\]|\$request->(?:input|get|query|post|all|only|route|header|cookie|string|integer)\(|\brequest\(\)->|\brequest\(\s*['"]|\bInput::get\(`),
	"go":   regexp.MustCompile(`\br\.URL\.Query\(\)|\b(?:r|req)\.(?:FormValue|PostFormValue|Form|PostForm|URL\.Path|URL\.RawQuery)\b|\b(?:r|req)\.Header\.Get\(|\bc\.(?:Query|Param|PostForm|FormValue|DefaultQuery|GetHeader|QueryParam|Params)\(|\bmux\.Vars\(|\bchi\.URLParam\(`),
	"rb":   regexp.MustCompile(`\bparams\[|\bparams\.(?:require|permit|fetch)\b|\brequest\.(?:params|query_parameters|body|referer)\b|\bcookies\[`),
	"java": regexp.MustCompile(`\.getParameter\(|\.getHeader\(|\.getQueryString\(|@RequestParam\b|@PathVariable\b|@RequestBody\b`),
	"cs":   regexp.MustCompile(`\bRequest\.(?:Query|Form|Headers|Cookies|RouteValues)\b|\[From(?:Query|Body|Route|Form)\]`),
}

func inputPattern(lang string) *regexp.Regexp {
	switch lang {
	case "ts":
		lang = "js"
	case "kotlin", "scala":
		lang = "java"
	}
	return userInput[lang]
}

var (
	jsAssign     = regexp.MustCompile(`^\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*(?::\s*[\w<>\[\]|. ]+)?\s*=\s*([^=].*)$`)
	jsDestruct   = regexp.MustCompile(`^\s*(?:const|let|var)\s+\{([^}]*)\}\s*=\s*(.+)$`)
	pyAssign     = regexp.MustCompile(`^\s*([A-Za-z_]\w*)\s*(?::\s*[\w\[\], .|]+)?\s*=\s*([^=].*)$`)
	phpAssign    = regexp.MustCompile(`^\s*\$([A-Za-z_]\w*)\s*=\s*([^=].*?);?\s*$`)
	goAssign     = regexp.MustCompile(`^\s*(?:var\s+)?([A-Za-z_]\w*)(?:\s*,\s*[A-Za-z_]\w*)*\s*(?::=|=)\s*(.+)$`)
	javaAssign   = regexp.MustCompile(`^\s*(?:final\s+)?(?:[\w<>\[\],.?]+\s+)?([A-Za-z_]\w*)\s*=\s*([^=].*?);?\s*$`)
	funcStartPat = map[string]*regexp.Regexp{
		"js":   regexp.MustCompile(`\bfunction\b[^{]*\{\s*$|=>\s*\{\s*$|^\s*(?:async\s+)?[A-Za-z_$][\w$]*\s*\([^)]*\)\s*\{\s*$`),
		"py":   regexp.MustCompile(`^\s*(?:async\s+)?def\s`),
		"php":  regexp.MustCompile(`\bfunction\b\s*&?\s*\w*\s*\(`),
		"go":   regexp.MustCompile(`^func\s|\bfunc\s*\(`),
		"rb":   regexp.MustCompile(`^\s*def\s`),
		"java": regexp.MustCompile(`^\s*(?:public|private|protected|internal|static|override|suspend|fun)\b[^;=]*\([^;]*\)\s*(?:[\w<>,. ?]+\s*)?(?:throws [\w, .]+)?\s*\{?\s*$`),
	}
)

// flowLang maps a file language to the rules above.
func flowLang(lang string) string {
	switch lang {
	case "ts":
		return "js"
	case "kotlin", "scala", "cs":
		return "java"
	}
	return lang
}

// assignment splits a line into the assigned names and the value.
func assignment(lang, line string) ([]string, string) {
	switch flowLang(lang) {
	case "js":
		if m := jsDestruct.FindStringSubmatch(line); m != nil {
			var names []string
			for _, part := range strings.Split(m[1], ",") {
				part = strings.TrimSpace(strings.SplitN(part, "=", 2)[0])
				if i := strings.LastIndex(part, ":"); i >= 0 {
					part = strings.TrimSpace(part[i+1:]) // { url: target } binds target
				}
				part = strings.TrimPrefix(part, "...")
				if part != "" {
					names = append(names, part)
				}
			}
			return names, m[2]
		}
		if m := jsAssign.FindStringSubmatch(line); m != nil {
			return []string{m[1]}, m[2]
		}
	case "py", "rb":
		if m := pyAssign.FindStringSubmatch(line); m != nil {
			return []string{m[1]}, m[2]
		}
	case "php":
		if m := phpAssign.FindStringSubmatch(line); m != nil {
			return []string{"$" + m[1]}, m[2]
		}
	case "go":
		if m := goAssign.FindStringSubmatch(line); m != nil {
			return []string{m[1]}, m[2]
		}
	case "java":
		if m := javaAssign.FindStringSubmatch(line); m != nil {
			return []string{m[1]}, m[2]
		}
	}
	return nil, ""
}

// mentions reports whether expr uses one of the names as a whole word.
func mentions(expr string, names map[string]int) (string, bool) {
	for name := range names {
		if name == "" {
			continue
		}
		i := strings.Index(expr, name)
		for i >= 0 {
			before := i == 0 || !isIdentByte(expr[i-1]) || (name[0] == '$' && expr[i-1] != '$')
			after := i+len(name) >= len(expr) || !isIdentByte(expr[i+len(name)])
			if before && after && (i == 0 || expr[i-1] != '.') {
				return name, true
			}
			next := strings.Index(expr[i+1:], name)
			if next < 0 {
				break
			}
			i += 1 + next
		}
	}
	return "", false
}

func isIdentByte(b byte) bool {
	return b == '_' || b == '$' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// taintedNames walks the function containing line (from its header down to
// line-1) and returns the local variables that hold request data, with the
// line where each one got it.
func taintedNames(f *codebase.File, line int) map[string]int {
	return taintedNamesWith(f, line, inputPattern(f.Lang))
}

// paramBinding finds function parameters bound to request data.
var paramBinding = regexp.MustCompile(`(?:@RequestParam|@PathVariable|@RequestBody|\[From\w+\])[^,)]*?\b([A-Za-z_]\w*)\s*[,)]`)

// taintedNamesWith is taintedNames with a given set of request sources.
func taintedNamesWith(f *codebase.File, line int, src *regexp.Regexp) map[string]int {
	lang := flowLang(f.Lang)
	start := funcStartPat[lang]
	if src == nil || start == nil {
		return nil
	}
	lines := strings.Split(f.Code(), "\n")
	if line-1 > len(lines) {
		return nil
	}
	from := 0
	for i := line - 2; i >= 0 && i >= line-120; i-- {
		if start.MatchString(lines[i]) {
			from = i
			break
		}
		if i == line-120 {
			from = i
		}
	}
	tainted := map[string]int{}
	// Function parameters bound to request data (FastAPI, Spring, ASP.NET).
	if from < len(lines) {
		header := lines[from]
		if lang == "java" || lang == "py" {
			for _, m := range paramBinding.FindAllStringSubmatch(header, -1) {
				tainted[m[1]] = from + 1
			}
		}
	}
	for i := from; i < line-1 && i < len(lines); i++ {
		names, value := assignment(f.Lang, lines[i])
		if len(names) == 0 {
			continue
		}
		origin := 0
		if src.MatchString(value) {
			origin = i + 1
		} else if v, ok := mentions(value, tainted); ok {
			origin = tainted[v] // keep the line where the data entered
		}
		if origin > 0 {
			for _, n := range names {
				if _, ok := tainted[n]; !ok {
					tainted[n] = origin
				}
			}
		}
	}
	return tainted
}

// flowFrom reports whether expr (the argument of a dangerous call at line)
// carries request data, directly or through a local variable, and from which
// line.
func flowFrom(f *codebase.File, line int, expr string) (int, bool) {
	src := inputPattern(f.Lang)
	if src == nil {
		return 0, false
	}
	if src.MatchString(expr) {
		return line, true
	}
	names := taintedNames(f, line)
	if name, ok := mentions(expr, names); ok {
		return names[name], true
	}
	return 0, false
}

// sinkArgs returns the argument text of the call whose name ends at offset
// end (just before "("), or the rest of the statement for an assignment.
func sinkArgs(code string, end int) string {
	for end < len(code) && (code[end] == ' ' || code[end] == '\t') {
		end++
	}
	if end < len(code) && code[end] == '(' {
		return callArgs(code, end)
	}
	stop := strings.IndexAny(code[end:], ";\n")
	if stop < 0 {
		stop = len(code) - end
	}
	return code[end : end+stop]
}
