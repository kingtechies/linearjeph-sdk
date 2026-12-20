package lof

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

// WAFFinding is one heuristic that fired.
type WAFFinding struct {
	Class string // sqli, xss, traversal, cmdi
	Rule  string
	Score int
	Where string // path, query, body
}

// WAFResult is the verdict of Inspect.
type WAFResult struct {
	Score    int
	Findings []WAFFinding
	Block    bool // Score >= the block threshold
}

type wafRule struct {
	class, name string
	re          *regexp.Regexp
	score       int
}

func wr(class, name, pattern string, score int) wafRule {
	return wafRule{class, name, regexp.MustCompile(pattern), score}
}

// Scores: a strong, unambiguous attack signature is 6 (the default block threshold); weaker hints are 2 to 3 and need
// company, so ordinary text ("O'Brien", "a -- b", "R&D <3") does not trip a block.
var wafRules = []wafRule{
	wr("sqli", "union-select", `\bunion\b[\s/*()]+(all[\s/*()]+)?select\b`, 6),
	wr("sqli", "tautology", `['"]\s*(or|and)\s*['"(]?\s*\w+\s*['"]?\s*(=|like)\s*['"(]?\s*\w+`, 6),
	wr("sqli", "or-1-eq-1", `\b(or|and)\s+\d+\s*=\s*\d+\b`, 5),
	wr("sqli", "time-delay", `\b(sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\(?\s*['"]?\d`, 6),
	wr("sqli", "schema-probe", `\b(information_schema|pg_catalog|sqlite_master|sysobjects|mysql\.user)\b`, 5),
	wr("sqli", "stacked-query", `;\s*(drop|alter|truncate|delete|insert|update|exec|create)\b`, 6),
	wr("sqli", "comment-tail", `(['"\d)])\s*(--|#|/\*)`, 3),
	wr("sqli", "quote-then-keyword", `'\s*(or|and|union|select|having|group\s+by|order\s+by)\b`, 3),
	wr("sqli", "load-file", `\b(load_file|into\s+(out|dump)file|xp_cmdshell|utl_http)\b`, 6),
	wr("xss", "script-tag", `<\s*script\b`, 6),
	wr("xss", "event-handler", `<[^>]{0,200}\bon[a-z]{3,20}\s*=`, 6),
	wr("xss", "js-uri", `\b(javascript|vbscript)\s*:`, 5),
	wr("xss", "embed-tags", `<\s*(iframe|object|embed|svg|math|meta|link|base)\b`, 4),
	wr("xss", "srcdoc-data-html", `\b(srcdoc\s*=|data:text/html)`, 5),
	wr("xss", "expression", `\b(document\.cookie|document\.domain|window\.location|eval\s*\(|alert\s*\(|String\.fromCharCode)`, 4),
	wr("traversal", "dot-dot", `(^|[\\/])\.\.([\\/]|$)`, 4),
	wr("traversal", "deep-dot-dot", `(\.\.[\\/]){2,}`, 6),
	wr("traversal", "sensitive-file", `(/etc/(passwd|shadow|hosts)|/proc/self/|boot\.ini|win\.ini|\\windows\\system32|\.\.[\\/].*\.(env|pem|key))`, 6),
	wr("traversal", "null-byte", `\x00`, 6),
	wr("cmdi", "shell-chain", `(;|\|\||&&|\||`+"`"+`|\$\()\s*(cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|zsh|python[0-9.]*|perl|php|powershell|cmd|rm|chmod|echo|ping|nslookup)\b`, 6),
	wr("cmdi", "subshell", `\$\([^)]{1,100}\)|`+"`[^`]{1,100}`", 3),
	wr("cmdi", "redirect-to-dev", `>\s*/dev/(tcp|udp|null)/?`, 5),
	wr("cmdi", "jndi", `\$\{\s*(jndi|env|sys|lower|upper):`, 6),
}

// WAF is the in-app heuristic filter. The zero value inspects with the default block threshold (6) and limits.
// Report-only is the default way to run it: log Result.Block findings first, switch to blocking once you have seen
// your own traffic. It is a second line of defence next to parameterised queries and output encoding, never a
// replacement for them.
type WAF struct {
	BlockScore    int // default 6
	MaxInspect    int // bytes of body looked at; default 1 MiB
	MaxValues     int // JSON strings looked at; default 5000
	MaxJSONDepth  int // default 24
	SkipBodyTypes []string
}

// Inspect scores a request: the path, the raw query string and (for JSON, form and text bodies) the string values.
// Input is URL-decoded up to twice, lower-cased, NUL bytes kept, SQL block comments collapsed to a space, and runs of
// whitespace folded before the rules run, so common encodings do not hide a payload.
func (w WAF) Inspect(path, rawQuery string, body []byte, contentType string) WAFResult {
	thr := w.BlockScore
	if thr <= 0 {
		thr = 6
	}
	var res WAFResult
	add := func(where, s string) {
		if s == "" {
			return
		}
		for _, f := range w.scan(where, s) {
			res.Findings = append(res.Findings, f)
		}
	}
	add("path", path)
	if rawQuery != "" {
		if vals, err := url.ParseQuery(rawQuery); err == nil {
			for k, vs := range vals {
				add("query", k)
				for _, v := range vs {
					add("query", v)
				}
			}
		} else {
			add("query", rawQuery)
		}
	}
	maxB := w.MaxInspect
	if maxB <= 0 {
		maxB = 1 << 20
	}
	if len(body) > maxB {
		body = body[:maxB]
	}
	ct := strings.ToLower(contentType)
	skip := false
	for _, s := range w.SkipBodyTypes {
		if strings.HasPrefix(ct, strings.ToLower(s)) {
			skip = true
		}
	}
	if len(body) > 0 && !skip {
		switch {
		case strings.Contains(ct, "json"):
			var v any
			if json.Unmarshal(body, &v) == nil {
				n := 0
				maxV := w.MaxValues
				if maxV <= 0 {
					maxV = 5000
				}
				depth := w.MaxJSONDepth
				if depth <= 0 {
					depth = 24
				}
				w.walk(v, 0, depth, &n, maxV, func(s string) { add("body", s) })
			} else {
				add("body", string(body))
			}
		case strings.Contains(ct, "x-www-form-urlencoded"):
			if vals, err := url.ParseQuery(string(body)); err == nil {
				for k, vs := range vals {
					add("body", k)
					for _, v := range vs {
						add("body", v)
					}
				}
			}
		case ct == "" || strings.HasPrefix(ct, "text/") || strings.Contains(ct, "xml"):
			add("body", string(body))
		}
	}
	// Per class, the strongest rule counts in full and every further distinct rule adds half: corroboration without
	// letting a long text with many weak hints run away.
	best := map[string][]int{}
	for _, f := range res.Findings {
		best[f.Class] = append(best[f.Class], f.Score)
	}
	for _, scores := range best {
		top, sum := 0, 0
		for _, s := range scores {
			sum += s
			if s > top {
				top = s
			}
		}
		res.Score += top + (sum-top)/2
	}
	res.Block = res.Score >= thr
	return res
}

func (w WAF) walk(v any, depth, maxDepth int, n *int, maxV int, f func(string)) {
	if depth > maxDepth || *n > maxV {
		return
	}
	switch x := v.(type) {
	case string:
		*n++
		f(x)
	case []any:
		for _, e := range x {
			w.walk(e, depth+1, maxDepth, n, maxV, f)
		}
	case map[string]any:
		for k, e := range x {
			*n++
			f(k)
			w.walk(e, depth+1, maxDepth, n, maxV, f)
		}
	}
}

var (
	sqlBlockComment = regexp.MustCompile(`/\*.*?\*/`)
	spaceRun        = regexp.MustCompile(`\s+`)
)

func wafNormalize(s string) string {
	if len(s) > 64<<10 {
		s = s[:64<<10]
	}
	for i := 0; i < 2; i++ {
		d, err := url.PathUnescape(s)
		if err != nil || d == s {
			break
		}
		s = d
	}
	s = strings.ToLower(s)
	s = sqlBlockComment.ReplaceAllString(s, " ")
	return spaceRun.ReplaceAllString(s, " ")
}

func (w WAF) scan(where, raw string) []WAFFinding {
	n := wafNormalize(raw)
	var out []WAFFinding
	seen := map[string]bool{}
	for _, r := range wafRules {
		if seen[r.name] {
			continue
		}
		if r.re.MatchString(n) || (r.class == "traversal" && r.re.MatchString(strings.ToLower(raw))) {
			seen[r.name] = true
			out = append(out, WAFFinding{Class: r.class, Rule: r.name, Score: r.score, Where: where})
		}
	}
	return out
}
