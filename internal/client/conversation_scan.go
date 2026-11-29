package client

import (
	"bufio"
	"bytes"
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
)

// secretPattern pairs a human-readable credential label with a pattern matched
// against local conversation transcripts before uploading them to a host.
type secretPattern struct {
	kind string
	re   *regexp.Regexp
}

var transcriptSecretPatterns = []secretPattern{
	{kind: "private key", re: regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)},
	{kind: "Anthropic API key", re: regexp.MustCompile(`sk-ant-api[0-9]{2}-[A-Za-z0-9_-]{20,}`)},
	{kind: "Anthropic OAuth token", re: regexp.MustCompile(`sk-ant-oat[0-9]{2}-[A-Za-z0-9_-]{20,}`)},
	{kind: "OpenAI API key", re: regexp.MustCompile(`sk-(?:proj-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,})`)},
	{kind: "GitHub token", re: regexp.MustCompile(`(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})`)},
	{kind: "AWS access key", re: regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{kind: "Slack token", re: regexp.MustCompile(`xox[baprs]-[0-9A-Za-z-]{10,}`)},
}

const (
	jsonlHeaderMaxLines = 10
	jsonlHeaderMaxBytes = 256 << 10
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

// scanConversationSecrets scans each collected conversation file in bounded
// overlapping chunks for known credential formats and any configured secret
// values, returning findings without ever including secret values.
func scanConversationSecrets(root *os.Root, files []ConversationFile, secrets map[string]string) ([]ConversationFinding, error) {
	var secretNames []string
	for name, val := range secrets {
		if len(val) >= 8 {
			secretNames = append(secretNames, name)
		}
	}
	sort.Strings(secretNames)

	var findings []ConversationFinding
	for _, f := range files {
		ff, err := scanOneConversationFile(root, f.SrcRel, secrets, secretNames)
		if err != nil {
			return nil, err
		}
		findings = append(findings, ff...)
	}
	return findings, nil
}

func scanOneConversationFile(root *os.Root, rel string, secrets map[string]string, secretNames []string) ([]ConversationFinding, error) {
	f, err := root.Open(rel)
	if err != nil {
		return nil, fmt.Errorf("scan conversation %s: %w", rel, err)
	}
	defer f.Close()

	const chunkSize = 64 << 10
	const overlap = 256
	buf := make([]byte, chunkSize)
	var tail []byte
	seen := map[string]bool{}
	var findings []ConversationFinding
	addFinding := func(kind string) {
		if !seen[kind] {
			seen[kind] = true
			findings = append(findings, ConversationFinding{Path: rel, Kind: kind})
		}
	}

	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			window := concatWindow(tail, buf[:n])
			for _, pat := range transcriptSecretPatterns {
				if pat.re.Match(window) {
					addFinding(pat.kind)
				}
			}
			for _, name := range secretNames {
				if bytes.Contains(window, []byte(secrets[name])) {
					addFinding("secret " + name)
				}
			}
			tail = keepTail(tail, window, overlap)
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return nil, fmt.Errorf("read conversation %s: %w", rel, rerr)
		}
	}
	return findings, nil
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

func sortedReviewSecrets(secrets map[string]string, minLen int) []string {
	var names []string
	for name, val := range secrets {
		if len(val) >= minLen {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func scanReviewWindow(window, sentinel []byte, rel string, secrets map[string]string, secretNames []string, seen map[string]bool, findings *[]review.Finding) {
	add := func(detail string) {
		if !seen[detail] {
			seen[detail] = true
			*findings = append(*findings, review.Finding{Path: rel, Category: "secrets", Detail: detail})
		}
	}
	if len(sentinel) > 0 && bytes.Contains(window, sentinel) {
		add("contains a session sentinel")
	}
	for _, name := range secretNames {
		if bytes.Contains(window, []byte(secrets[name])) {
			add("contains secret " + name)
		}
	}
}

func copyAndReviewConvStream(dst io.Writer, src io.Reader, rel string, limit int64, secrets map[string]string) ([]review.Finding, int64, error) {
	secretNames := sortedReviewSecrets(secrets, 4)
	sentinel := []byte(review.DefaultSentinelPrefix)

	const chunkSize = 32 << 10
	const overlap = 256
	buf := make([]byte, chunkSize)
	var tail []byte
	var written int64
	seen := map[string]bool{}
	var findings []review.Finding

	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			written += int64(n)
			if written > limit {
				return nil, written, errCopyTooBig
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return nil, written, fmt.Errorf("write conversation %s: %w", rel, werr)
			}
			window := concatWindow(tail, buf[:n])
			scanReviewWindow(window, sentinel, rel, secrets, secretNames, seen, &findings)
			tail = keepTail(tail, window, overlap)
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return nil, written, fmt.Errorf("read conversation %s: %w", rel, rerr)
		}
	}
	return findings, written, nil
}
