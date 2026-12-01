package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/client/review"
	"github.com/iamlakshya/simstim/internal/redact"
)

// pemPrivateKeyHeaderRe catches bare PEM private-key headers even when the
// matching END footer is absent or truncated from a transcript; full PEM
// blocks and all other credential shapes come from redact.Patterns().
var pemPrivateKeyHeaderRe = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)

// beforeScanConversationFile runs right before opening a local transcript for
// secret scanning. Nil in production; tests use it to simulate transcript
// growth between collection and scanning.
var beforeScanConversationFile func(rel string)

const (
	jsonlHeaderMaxLines = 10
	jsonlHeaderMaxBytes = 256 << 10

	convScanChunkSize  = 64 << 10
	convScanMinOverlap = 1024     // covers all redact.Patterns(), including ~1020-byte PyPI tokens
	convScanMaxOverlap = 64 << 10 // caps overlap memory while covering PEM keys and long tokens
)

// readJSONLCWD reads the first few JSON lines from r (bounded) and returns the
// recorded session working directory (payload.cwd or top-level cwd), if any.
func readJSONLCWD(r io.Reader) (string, bool) {
	lr := io.LimitReader(r, jsonlHeaderMaxBytes)
	br := bufio.NewReaderSize(lr, 32<<10)
	for range jsonlHeaderMaxLines {
		line, err := br.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			if cwd, ok := extractJSONLCWD(trimmed); ok {
				return cwd, true
			}
		}
		if err != nil {
			break
		}
	}
	return "", false
}

func extractJSONLCWD(line []byte) (string, bool) {
	var rec struct {
		Type    string `json:"type"`
		Cwd     string `json:"cwd"`
		Payload struct {
			Cwd string `json:"cwd"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(line, &rec); err != nil {
		return "", false
	}
	raw := strings.TrimSpace(rec.Payload.Cwd)
	if raw == "" {
		raw = strings.TrimSpace(rec.Cwd)
	}
	if raw == "" {
		return "", false
	}
	return normalizeMatchedCWD(raw), true
}

func normalizeMatchedCWD(raw string) string {
	// Strip Windows extended-length prefix \\?\ when present.
	raw = strings.TrimPrefix(raw, `\\?\`)
	return filepath.ToSlash(filepath.Clean(raw))
}

func jsonlMatchesCWD(root *os.Root, rel string, want map[string]bool) (bool, error) {
	f, err := root.Open(rel)
	if err != nil {
		return false, fmt.Errorf("open %s: %w", rel, err)
	}
	defer f.Close()
	cwd, ok := readJSONLCWD(f)
	if !ok {
		return false, nil
	}
	return want[cwd], nil
}

type secretNeedle struct {
	name   string
	needle []byte
}

func buildSecretNeedles(secrets map[string]string) ([]secretNeedle, int) {
	if len(secrets) == 0 {
		return nil, convScanMinOverlap
	}
	names := make([]string, 0, len(secrets))
	for name, val := range secrets {
		if len(val) >= redact.MinSecretLen {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	var needles []secretNeedle
	overlap := convScanMinOverlap
	for _, name := range names {
		for _, form := range redact.EscapedForms(secrets[name]) {
			if len(form) < redact.MinSecretLen {
				continue
			}
			b := []byte(form)
			needles = append(needles, secretNeedle{name: name, needle: b})
			if len(b)-1 > overlap {
				overlap = len(b) - 1
			}
		}
	}
	if overlap > convScanMaxOverlap {
		overlap = convScanMaxOverlap
	}
	return needles, overlap
}

func clearSecretNeedles(needles []secretNeedle) {
	for i := range needles {
		clear(needles[i].needle)
		needles[i].needle = nil
	}
}

// scanConversationSecrets scans each collected conversation file in bounded
// overlapping chunks for canonical credential formats (internal/redact) and
// configured secret values (raw and escaped forms), enforcing ctx and the
// aggregate byte budget maxBytes without ever including secret values.
func scanConversationSecrets(ctx context.Context, root *os.Root, files []ConversationFile, maxBytes int64, agentKind string, secrets map[string]string) ([]ConversationFinding, error) {
	pats, err := redact.Patterns()
	if err != nil {
		return nil, fmt.Errorf("load credential patterns: %w", err)
	}
	needles, overlap := buildSecretNeedles(secrets)
	defer clearSecretNeedles(needles)

	remaining := maxBytes
	var scanned int64
	var findings []ConversationFinding
	for _, f := range files {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, fmt.Errorf("scan conversation %s: %w", f.SrcRel, err)
			}
		}
		if beforeScanConversationFile != nil {
			beforeScanConversationFile(f.SrcRel)
		}
		ff, n, err := scanOneConversationFile(ctx, root, f.SrcRel, remaining, overlap, pats, needles)
		if err != nil {
			if errors.Is(err, errCopyTooBig) {
				return nil, conversationTooBigError(agentKind, scanned+n, maxBytes)
			}
			return nil, err
		}
		scanned += n
		if remaining >= 0 {
			remaining -= n
		}
		findings = append(findings, ff...)
	}
	return findings, nil
}

func scanOneConversationFile(ctx context.Context, root *os.Root, rel string, limit int64, overlap int, pats []redact.Pattern, needles []secretNeedle) ([]ConversationFinding, int64, error) {
	f, err := root.Open(rel)
	if err != nil {
		return nil, 0, fmt.Errorf("scan conversation %s: %w", rel, err)
	}
	defer f.Close()

	seen := map[string]bool{}
	var findings []ConversationFinding
	addFinding := func(kind string) {
		if !seen[kind] {
			seen[kind] = true
			findings = append(findings, ConversationFinding{Path: rel, Kind: kind})
		}
	}

	n, err := scanSlidingStream(ctx, nil, f, rel, limit, overlap, func(window []byte) {
		for _, pat := range pats {
			if pat.Re.Match(window) {
				kind := pat.Description
				if pat.ID == "private-key-pem" {
					kind = "private key"
				}
				if kind == "" {
					kind = pat.ID
				}
				addFinding(kind)
			}
		}
		if !seen["private key"] && pemPrivateKeyHeaderRe.Match(window) {
			addFinding("private key")
		}
		for _, nd := range needles {
			if bytes.Contains(window, nd.needle) {
				addFinding("secret " + nd.name)
			}
		}
	})
	if err != nil {
		return nil, n, err
	}
	return findings, n, nil
}

func scanSlidingStream(ctx context.Context, dst io.Writer, src io.Reader, rel string, limit int64, overlap int, onWindow func(window []byte)) (int64, error) {
	if overlap < 0 {
		overlap = 0
	}
	buf := make([]byte, convScanChunkSize)
	defer clear(buf)
	var tail []byte
	defer func() { clear(tail) }()
	var written int64

	for {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return written, fmt.Errorf("read conversation %s: %w", rel, err)
			}
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			written += int64(n)
			if limit >= 0 && written > limit {
				return written, errCopyTooBig
			}
			if dst != nil {
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return written, fmt.Errorf("write conversation %s: %w", rel, werr)
				}
			}
			window := concatWindow(tail, buf[:n])
			onWindow(window)
			tail = keepTail(tail, window, overlap)
			clear(window)
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return written, fmt.Errorf("read conversation %s: %w", rel, rerr)
		}
	}
	return written, nil
}

func concatWindow(tail, chunk []byte) []byte {
	window := make([]byte, 0, len(tail)+len(chunk))
	window = append(window, tail...)
	return append(window, chunk...)
}

func keepTail(dst, window []byte, overlap int) []byte {
	if len(window) > overlap {
		return append(dst[:0], window[len(window)-overlap:]...)
	}
	return append(dst[:0], window...)
}

func copyAndReviewConvStream(ctx context.Context, dst io.Writer, src io.Reader, rel string, limit int64, secrets map[string]string) ([]review.Finding, int64, error) {
	needles, overlap := buildSecretNeedles(secrets)
	defer clearSecretNeedles(needles)
	sentinel := []byte(review.DefaultSentinelPrefix)
	if len(sentinel)-1 > overlap {
		overlap = len(sentinel) - 1
	}

	seen := map[string]bool{}
	var findings []review.Finding
	add := func(detail string) {
		if !seen[detail] {
			seen[detail] = true
			findings = append(findings, review.Finding{Path: rel, Category: "secrets", Detail: detail})
		}
	}

	written, err := scanSlidingStream(ctx, dst, src, rel, limit, overlap, func(window []byte) {
		if len(sentinel) > 0 && bytes.Contains(window, sentinel) {
			add("contains a session sentinel")
		}
		for _, nd := range needles {
			if bytes.Contains(window, nd.needle) {
				add("contains secret " + nd.name)
			}
		}
	})
	if err != nil {
		return nil, written, err
	}
	return findings, written, nil
}
