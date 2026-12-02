package grant

import (
	"errors"
	"fmt"
	"strings"
)

const (
	maxPathPatternBytes    = 4096
	maxPathPatternSegments = 128
)

// ValidatePathPattern checks that pat is a canonical HTTP path pattern without
// query strings, fragments, backslashes, control characters or dot segments.
func ValidatePathPattern(pat string) error {
	if !strings.HasPrefix(pat, "/") {
		return errors.New("path pattern must start with '/'. Try: prefix the path with '/'")
	}
	if len(pat) > maxPathPatternBytes {
		return fmt.Errorf("path pattern exceeds %d bytes. Try: shorten the path pattern", maxPathPatternBytes)
	}
	if strings.ContainsAny(pat, "?#\\\r\n\x00") || hasControlChar(pat) {
		return errors.New("path pattern must not contain query strings, fragments, backslashes or control characters. Try: match the canonical path only")
	}
	segs := 0
	for seg := range strings.SplitSeq(pat, "/") {
		if seg == "." || seg == ".." {
			return errors.New("path pattern must not contain '.' or '..' segments. Try: write a canonical path pattern")
		}
		if seg != "" {
			segs++
			if segs > maxPathPatternSegments {
				return fmt.Errorf("path pattern exceeds %d segments. Try: shorten the path pattern with '**'", maxPathPatternSegments)
			}
		}
	}
	return nil
}

func hasControlChar(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// MatchPathPattern matches canonPath against pattern in O(len(pattern)*len(path))
// time without backtracking blowups:
//   - exact path ("/v1/items" matches "/v1/items" only, never "/v1/items/")
//   - trailing slash prefix ("/v1/" matches "/v1/" and "/v1/a/b", and
//     "/repos/*/issues/" matches "/repos/foo/issues/" and "/repos/foo/issues/1")
//   - single-segment glob "*" ("/repos/*/issues" matches "/repos/foo/issues",
//     never "/repos/foo/issues/")
//   - multi-segment glob "**" ("/v1/**" matches "/v1", "/v1/" and "/v1/a/b")
func MatchPathPattern(pattern, canonPath string) bool {
	if pattern == "" || pattern == "/**" {
		return true
	}
	if !strings.HasPrefix(canonPath, "/") {
		return false
	}
	if !strings.Contains(pattern, "*") {
		if strings.HasSuffix(pattern, "/") {
			return strings.HasPrefix(canonPath, pattern)
		}
		return canonPath == pattern
	}
	return matchPathTokens(compilePathPattern(pattern), splitPathSegs(canonPath))
}

type pathTokenKind uint8

const (
	tokLiteral  pathTokenKind = iota
	tokWild                   // single non-empty segment containing '*'
	tokAnyOne                 // any single segment including trailing-slash ""
	tokGlobStar               // zero or more segments ("**")
)

type pathToken struct {
	kind pathTokenKind
	text string
}

// splitPathSegs splits a canonical path starting with "/" into segments while
// preserving a trailing slash as a final empty segment (so "/v1/items" and
// "/v1/items/" remain distinct).
func splitPathSegs(p string) []string {
	return strings.Split(strings.TrimPrefix(p, "/"), "/")
}

func compilePathPattern(pat string) []pathToken {
	if pat == "" || pat == "/**" || pat == "/" {
		return []pathToken{{kind: tokGlobStar}}
	}
	trailingSlash := strings.HasSuffix(pat, "/")
	body := strings.TrimPrefix(pat, "/")
	if trailingSlash {
		body = strings.TrimSuffix(body, "/")
	}
	rawSegs := strings.Split(body, "/")
	tokens := make([]pathToken, 0, len(rawSegs)+2)
	for _, seg := range rawSegs {
		switch {
		case seg == "**":
			tokens = append(tokens, pathToken{kind: tokGlobStar})
		case strings.Contains(seg, "*"):
			tokens = append(tokens, pathToken{kind: tokWild, text: seg})
		default:
			tokens = append(tokens, pathToken{kind: tokLiteral, text: seg})
		}
	}
	if trailingSlash {
		// A trailing slash matches the directory itself ("/" -> final "") or
		// any deeper subpath: at least one segment followed by any suffix.
		tokens = append(tokens, pathToken{kind: tokAnyOne}, pathToken{kind: tokGlobStar})
	}
	return tokens
}

func matchPathTokens(pat []pathToken, pathSegs []string) bool {
	dp := make([]bool, len(pathSegs)+1)
	dp[0] = true
	for i := 0; i < len(pat); i++ {
		tok := pat[i]
		if tok.kind == tokGlobStar {
			for i+1 < len(pat) && pat[i+1].kind == tokGlobStar {
				i++
			}
			matched := false
			for j := 0; j <= len(pathSegs); j++ {
				if dp[j] {
					matched = true
				} else if matched {
					dp[j] = true
				}
			}
			continue
		}
		for j := len(pathSegs); j >= 1; j-- {
			if !dp[j-1] {
				dp[j] = false
				continue
			}
			seg := pathSegs[j-1]
			switch tok.kind {
			case tokAnyOne:
				dp[j] = true
			case tokLiteral:
				dp[j] = seg == tok.text
			case tokWild:
				dp[j] = seg != "" && matchSegWildcard(tok.text, seg)
			default:
				dp[j] = false
			}
		}
		dp[0] = false
	}
	return dp[len(pathSegs)]
}

func pathPatternsOverlap(a, b string) bool {
	if a == "" || b == "" || a == "/**" || b == "/**" || a == b {
		return true
	}
	ta := compilePathPattern(a)
	tb := compilePathPattern(b)
	m, n := len(ta), len(tb)
	dp := make([][]bool, m+1)
	for i := range dp {
		dp[i] = make([]bool, n+1)
	}
	dp[0][0] = true
	for i := 0; i <= m; i++ {
		for j := 0; j <= n; j++ {
			if dp[i][j] {
				stepOverlapDP(dp, ta, tb, i, j)
			}
		}
	}
	return dp[m][n]
}

func stepOverlapDP(dp [][]bool, ta, tb []pathToken, i, j int) {
	m, n := len(ta), len(tb)
	if i < m && ta[i].kind == tokGlobStar {
		dp[i+1][j] = true
		if j < n {
			dp[i][j+1] = true
		}
	}
	if j < n && tb[j].kind == tokGlobStar {
		dp[i][j+1] = true
		if i < m {
			dp[i+1][j] = true
		}
	}
	if i < m && j < n && ta[i].kind != tokGlobStar && tb[j].kind != tokGlobStar && tokensOverlap(ta[i], tb[j]) {
		dp[i+1][j+1] = true
	}
}

func tokensOverlap(a, b pathToken) bool {
	if a.kind == tokAnyOne || b.kind == tokAnyOne {
		return true
	}
	if a.kind == tokLiteral && b.kind == tokLiteral {
		return a.text == b.text
	}
	if (a.kind == tokLiteral && a.text == "") || (b.kind == tokLiteral && b.text == "") {
		return false
	}
	return segWildcardsOverlap(a.text, b.text)
}

func segWildcardsOverlap(a, b string) bool {
	if a == "*" || b == "*" {
		return true
	}
	aStar, bStar := strings.Contains(a, "*"), strings.Contains(b, "*")
	switch {
	case !aStar && !bStar:
		return a == b
	case !bStar:
		return matchSegWildcard(a, b)
	case !aStar:
		return matchSegWildcard(b, a)
	}
	ap, as := a[:strings.IndexByte(a, '*')], a[strings.LastIndexByte(a, '*')+1:]
	bp, bs := b[:strings.IndexByte(b, '*')], b[strings.LastIndexByte(b, '*')+1:]
	prefOK := strings.HasPrefix(ap, bp) || strings.HasPrefix(bp, ap)
	sufOK := strings.HasSuffix(as, bs) || strings.HasSuffix(bs, as)
	return prefOK && sufOK
}

func matchSegWildcard(pat, seg string) bool {
	if pat == "*" {
		return true
	}
	if !strings.Contains(pat, "*") {
		return pat == seg
	}
	parts := strings.Split(pat, "*")
	if !strings.HasPrefix(seg, parts[0]) {
		return false
	}
	rem := seg[len(parts[0]):]
	for _, mid := range parts[1 : len(parts)-1] {
		idx := strings.Index(rem, mid)
		if idx < 0 {
			return false
		}
		rem = rem[idx+len(mid):]
	}
	return strings.HasSuffix(rem, parts[len(parts)-1])
}
