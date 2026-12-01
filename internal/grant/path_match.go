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
//   - exact path ("/v1/items")
//   - trailing slash prefix ("/v1/" matches "/v1/" and "/v1/a/b")
//   - single-segment glob "*" ("/repos/*/issues")
//   - multi-segment glob "**" ("/v1/**" matches "/v1", "/v1/" and "/v1/a/b")
func MatchPathPattern(pattern, canonPath string) bool {
	if pattern == "" || pattern == "/**" {
		return true
	}
	if strings.HasSuffix(pattern, "/") && !strings.Contains(pattern, "*") {
		return strings.HasPrefix(canonPath, pattern)
	}
	return matchPathSegments(splitPathSegs(pattern), splitPathSegs(canonPath))
}

func splitPathSegs(p string) []string {
	trimmed := strings.Trim(p, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func matchPathSegments(pat, pathSegs []string) bool {
	dp := make([]bool, len(pathSegs)+1)
	dp[0] = true
	for i := 0; i < len(pat); i++ {
		p := pat[i]
		if p == "**" {
			for i+1 < len(pat) && pat[i+1] == "**" {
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
			dp[j] = dp[j-1] && matchSegWildcard(p, pathSegs[j-1])
		}
		dp[0] = false
	}
	return dp[len(pathSegs)]
}

func pathPatternsOverlap(a, b string) bool {
	if a == "" || b == "" || a == "/**" || b == "/**" || a == b {
		return true
	}
	if MatchPathPattern(a, b) || MatchPathPattern(b, a) {
		return true
	}
	if !strings.Contains(a, "*") && !strings.Contains(b, "*") {
		return false
	}
	sa := patternSegsForOverlap(a)
	sb := patternSegsForOverlap(b)
	m, n := len(sa), len(sb)
	dp := make([][]bool, m+1)
	for i := range dp {
		dp[i] = make([]bool, n+1)
	}
	dp[0][0] = true
	for i := 0; i <= m; i++ {
		for j := 0; j <= n; j++ {
			if dp[i][j] {
				stepOverlapDP(dp, sa, sb, i, j)
			}
		}
	}
	return dp[m][n]
}

func stepOverlapDP(dp [][]bool, sa, sb []string, i, j int) {
	m, n := len(sa), len(sb)
	if i < m && sa[i] == "**" {
		dp[i+1][j] = true
		if j < n {
			dp[i][j+1] = true
		}
	}
	if j < n && sb[j] == "**" {
		dp[i][j+1] = true
		if i < m {
			dp[i+1][j] = true
		}
	}
	if i < m && j < n && sa[i] != "**" && sb[j] != "**" && segWildcardsOverlap(sa[i], sb[j]) {
		dp[i+1][j+1] = true
	}
}

func patternSegsForOverlap(pat string) []string {
	segs := splitPathSegs(pat)
	if strings.HasSuffix(pat, "/") && !strings.Contains(pat, "*") {
		return append(segs, "**")
	}
	return segs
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
