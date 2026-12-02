package egress

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
)

func normalizeDecoyHostPattern(raw string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
}

func matchDecoyHostAny(patterns []string, host string) bool {
	for _, pat := range patterns {
		if matchDecoyHostPattern(pat, host) {
			return true
		}
	}
	return false
}

// matchDecoyHostPattern matches exact hosts (sts.amazonaws.com, github.com),
// leading suffix wildcards (*.amazonaws.com) and single-label wildcards in any
// label position (sts.*.amazonaws.com).
func matchDecoyHostPattern(pattern, host string) bool {
	pat := normalizeDecoyHostPattern(pattern)
	h := normalizeDecoyHostPattern(host)
	if pat == "" || h == "" {
		return false
	}
	if pat == h {
		return true
	}
	if strings.HasPrefix(pat, "*.") && !strings.Contains(pat[2:], "*") {
		suffix := pat[1:]
		return len(h) > len(suffix) && strings.HasSuffix(h, suffix)
	}
	pLabels := strings.Split(pat, ".")
	hLabels := strings.Split(h, ".")
	if len(pLabels) != len(hLabels) {
		return false
	}
	for i := range pLabels {
		if pLabels[i] == "*" {
			if hLabels[i] == "" {
				return false
			}
			continue
		}
		if pLabels[i] != hLabels[i] {
			return false
		}
	}
	return true
}

func stripHostPortForDecoy(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return s
}

func stripASCIIWhitespace(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c == '\r' || c == '\n' || c == ' ' || c == '\t' {
			continue
		}
		out = append(out, c)
	}
	return out
}

// asciiFoldLower lowercases only ASCII A-Z bytes so byte offsets stay 1:1
// with the original string even when it contains multi-byte Unicode runes
// whose Unicode case-fold changes UTF-8 byte length (such as U+0130 or U+212A).
func asciiFoldLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func replaceCaseInsensitive(s, sub, repl string) string {
	if sub == "" {
		return s
	}
	lowS := asciiFoldLower(s)
	lowSub := asciiFoldLower(sub)
	if !strings.Contains(lowS, lowSub) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		idx := strings.Index(lowS[i:], lowSub)
		if idx < 0 {
			b.WriteString(s[i:])
			break
		}
		b.WriteString(s[i : i+idx])
		b.WriteString(repl)
		i += idx + len(lowSub)
	}
	return b.String()
}

// replaceHostDecoy replaces occurrences of sub in s case-insensitively (using
// ASCII folding so multi-byte UTF-8 byte offsets stay exact), matching both
// contiguous spans and spans split across DNS label dots (matching CheckDNS).
func replaceHostDecoy(s, sub, repl string) string {
	lowSub := asciiFoldLower(sub)
	if lowSub == "" {
		return s
	}
	out := replaceCaseInsensitive(s, sub, repl)
	if strings.ContainsRune(lowSub, '.') || !strings.ContainsRune(out, '.') {
		return out
	}
	noDots := make([]byte, 0, len(out))
	origIdx := make([]int, 0, len(out))
	for i := range len(out) {
		c := out[i]
		if c == '.' {
			continue
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		noDots = append(noDots, c)
		origIdx = append(origIdx, i)
	}
	noDotsStr := string(noDots)
	if !strings.Contains(noDotsStr, lowSub) {
		return out
	}
	var b strings.Builder
	prevOrig := 0
	for pos := 0; pos < len(noDotsStr); {
		rel := strings.Index(noDotsStr[pos:], lowSub)
		if rel < 0 {
			break
		}
		startIdx := pos + rel
		endIdx := startIdx + len(lowSub) - 1
		origStart := origIdx[startIdx]
		origEnd := origIdx[endIdx] + 1
		b.WriteString(out[prevOrig:origStart])
		b.WriteString(repl)
		prevOrig = origEnd
		pos = endIdx + 1
	}
	b.WriteString(out[prevOrig:])
	return b.String()
}

type prefixReadCloser struct {
	prefix []byte
	err    error
	r      io.Reader
	c      io.Closer
}

func (p *prefixReadCloser) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if err != nil && err != io.EOF {
		return n, fmt.Errorf("egress: read request body: %w", err)
	}
	return n, err //nolint:wrapcheck // io.EOF must pass through unwrapped for io.Copy
}

func (p *prefixReadCloser) Close() error {
	if p.c == nil {
		return nil
	}
	if err := p.c.Close(); err != nil {
		return fmt.Errorf("egress: close request body: %w", err)
	}
	return nil
}

// peekRequestBody reads up to limit bytes from r.Body without losing any bytes
// for downstream forwarding, preserving any partial prefix even on read error.
func peekRequestBody(r *http.Request, limit int64) ([]byte, error) {
	if r == nil || r.Body == nil || r.Body == http.NoBody || limit <= 0 {
		return nil, nil
	}
	if p, ok := r.Body.(*prefixReadCloser); ok {
		return p.prefix, p.err
	}
	orig := r.Body
	var (
		buf []byte
		err error
	)
	withBodyReadDeadline(r, false, func() {
		buf, err = io.ReadAll(io.LimitReader(orig, limit))
	})
	var wrapped error
	if err != nil {
		wrapped = fmt.Errorf("egress: inspect request body: %w. Try: retry the request without interrupting the body stream", err)
	}
	r.Body = &prefixReadCloser{
		prefix: buf,
		err:    wrapped,
		r:      io.MultiReader(bytes.NewReader(buf), orig),
		c:      orig,
	}
	return buf, wrapped
}
