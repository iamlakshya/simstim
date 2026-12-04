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

	"github.com/iamlakshya/simstim/internal/brand"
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

	convScanChunkSize    = 64 << 10
	convScanRegexOverlap = 1024 // covers all redact.Patterns(), including ~1020-byte PyPI tokens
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

func openConversationHomeBase(homeDir string) (*checkedBaseDir, error) {
	realHome, err := filepath.EvalSymlinks(homeDir)
	if err != nil {
		return nil, fmt.Errorf("resolve home folder %s: %w", CleanPath(homeDir), err)
	}
	var folders []privateFolder
	for _, d := range privateFolders {
		if fi, serr := os.Stat(filepath.Join(realHome, filepath.FromSlash(d))); serr == nil {
			folders = append(folders, privateFolder{name: d, info: fi})
		}
	}
	base, why, err := openCheckedBaseDir(realHome, folders)
	if err != nil {
		return nil, fmt.Errorf("open home folder %s: %w", CleanPath(homeDir), err)
	}
	if why != "" {
		return nil, &UserError{
			Msg:  fmt.Sprintf("refused to read home folder %s: %s", CleanPath(homeDir), why),
			Hint: "Keep conversation folders out of private directories.",
			Code: "copy_sensitive",
			Kind: KindRefused,
		}
	}
	return base, nil
}

func jsonlMatchesCWD(base *checkedBaseDir, rel string, want map[string]bool) (bool, error) {
	f, _, why, err := base.openRegular(rel)
	if err != nil {
		return false, fmt.Errorf("open %s: %w", rel, err)
	}
	if why != "" {
		return false, nil
	}
	defer f.Close()
	cwd, ok := readJSONLCWD(f)
	if !ok {
		return false, nil
	}
	return want[cwd], nil
}

type kmpMatcher struct {
	name    string
	pattern []byte
	lps     []int
	matched int
	found   bool
}

func newKMPMatcher(name string, pattern []byte) *kmpMatcher {
	lps := make([]int, len(pattern))
	for i, j := 1, 0; i < len(pattern); {
		switch {
		case pattern[i] == pattern[j]:
			j++
			lps[i] = j
			i++
		case j > 0:
			j = lps[j-1]
		default:
			lps[i] = 0
			i++
		}
	}
	return &kmpMatcher{
		name:    name,
		pattern: pattern,
		lps:     lps,
	}
}

func (m *kmpMatcher) reset() {
	m.matched = 0
	m.found = false
}

func (m *kmpMatcher) feed(chunk []byte) bool {
	if m.found || len(m.pattern) == 0 {
		return m.found
	}
	j := m.matched
	pat := m.pattern
	lps := m.lps
	for _, b := range chunk {
		for j > 0 && b != pat[j] {
			j = lps[j-1]
		}
		if b == pat[j] {
			j++
			if j == len(pat) {
				m.matched = 0
				m.found = true
				return true
			}
		}
	}
	m.matched = j
	return false
}

func buildSecretMatchers(secrets map[string]string) []*kmpMatcher {
	if len(secrets) == 0 {
		return nil
	}
	names := make([]string, 0, len(secrets))
	for name, val := range secrets {
		if len(val) >= redact.MinSecretLen {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	var matchers []*kmpMatcher
	for _, name := range names {
		for _, form := range redact.EscapedForms(secrets[name]) {
			if len(form) < redact.MinSecretLen {
				continue
			}
			matchers = append(matchers, newKMPMatcher(name, []byte(form)))
		}
	}
	return matchers
}

func clearSecretMatchers(matchers []*kmpMatcher) {
	for _, m := range matchers {
		clear(m.pattern)
		clear(m.lps)
		m.pattern = nil
		m.lps = nil
	}
}

// scanConversationSecrets scans each collected conversation file in bounded
// chunks for canonical credential formats (internal/redact) and configured
// secret values (raw and escaped forms via streaming KMP matchers), writing an
// exact private snapshot of the scanned bytes so later uploads never read
// unreviewed appends from live files. It enforces ctx and the aggregate byte
// budget maxBytes without ever including secret values.
func scanConversationSecrets(ctx context.Context, base *checkedBaseDir, files []ConversationFile, maxBytes int64, agentKind string, secrets map[string]string) ([]ConversationFinding, string, int64, error) {
	pats, err := redact.Patterns()
	if err != nil {
		return nil, "", 0, fmt.Errorf("load credential patterns: %w", err)
	}
	snapDir, err := os.MkdirTemp("", brand.Name+"-conv-*")
	if err != nil {
		return nil, "", 0, fmt.Errorf("create conversation snapshot folder: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(snapDir)
		}
	}()
	snapRoot, err := os.OpenRoot(snapDir)
	if err != nil {
		return nil, "", 0, fmt.Errorf("open conversation snapshot folder: %w", err)
	}
	defer snapRoot.Close()

	matchers := buildSecretMatchers(secrets)
	defer clearSecretMatchers(matchers)

	remaining := maxBytes
	var scanned int64
	var findings []ConversationFinding
	for i := range files {
		f := &files[i]
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, "", 0, fmt.Errorf("scan conversation %s: %w", f.SrcRel, err)
			}
		}
		if beforeScanConversationFile != nil {
			beforeScanConversationFile(f.SrcRel)
		}
		for _, m := range matchers {
			m.reset()
		}
		snapName := fmt.Sprintf("%d.snap", i)
		ff, n, err := scanOneConversationFile(ctx, base, f.SrcRel, snapRoot, snapName, remaining, pats, matchers)
		if err != nil {
			if errors.Is(err, errCopyTooBig) {
				return nil, "", 0, conversationTooBigError(agentKind, scanned+n, maxBytes)
			}
			return nil, "", 0, err
		}
		f.snapshotRel = snapName
		f.Size = n
		scanned += n
		if remaining >= 0 {
			remaining -= n
		}
		findings = append(findings, ff...)
	}
	ok = true
	return findings, snapDir, scanned, nil
}

func openConversationFileForScan(base *checkedBaseDir, rel string) (*os.File, error) {
	f, _, why, err := base.openRegular(rel)
	if err != nil {
		return nil, fmt.Errorf("scan conversation %s: %w", rel, err)
	}
	if why != "" {
		return nil, &UserError{
			Msg:  fmt.Sprintf("refused to carry conversation file %s: %s", CleanPath(rel), why),
			Hint: "Remove symbolic links, special files and private files from the agent's session folder before using --continue.",
			Code: "copy_sensitive",
			Kind: KindRefused,
		}
	}
	return f, nil
}

func scanOneConversationFile(ctx context.Context, base *checkedBaseDir, rel string, snapRoot *os.Root, snapName string, limit int64, pats []redact.Pattern, matchers []*kmpMatcher) ([]ConversationFinding, int64, error) {
	f, err := openConversationFileForScan(base, rel)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()

	snapFile, err := snapRoot.OpenFile(snapName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, 0, fmt.Errorf("create conversation snapshot for %s: %w", rel, err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = snapFile.Close()
		}
	}()

	seen := map[string]bool{}
	var findings []ConversationFinding
	addFinding := func(kind string) {
		if !seen[kind] {
			seen[kind] = true
			findings = append(findings, ConversationFinding{Path: rel, Kind: kind})
		}
	}

	n, err := scanSlidingStream(ctx, snapFile, f, rel, limit, convScanRegexOverlap, func(chunk, window []byte) {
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
		for _, m := range matchers {
			if !seen["secret "+m.name] && m.feed(chunk) {
				addFinding("secret " + m.name)
			}
		}
	})
	if err != nil {
		return nil, n, err
	}
	closed = true
	if cerr := snapFile.Close(); cerr != nil {
		return nil, n, fmt.Errorf("close conversation snapshot for %s: %w", rel, cerr)
	}
	return findings, n, nil
}

func scanSlidingStream(ctx context.Context, dst io.Writer, src io.Reader, rel string, limit int64, overlap int, onChunk func(chunk, window []byte)) (int64, error) {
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
			chunk := buf[:n]
			if dst != nil {
				if _, werr := dst.Write(chunk); werr != nil {
					return written, fmt.Errorf("write conversation %s: %w", rel, werr)
				}
			}
			if overlap > 0 {
				window := concatWindow(tail, chunk)
				onChunk(chunk, window)
				tail = keepTail(tail, window, overlap)
				clear(window)
			} else {
				onChunk(chunk, chunk)
			}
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
	matchers := buildSecretMatchers(secrets)
	defer clearSecretMatchers(matchers)
	var sentinelMatcher *kmpMatcher
	if len(review.DefaultSentinelPrefix) > 0 {
		sentinelMatcher = newKMPMatcher("", []byte(review.DefaultSentinelPrefix))
	}

	seen := map[string]bool{}
	var findings []review.Finding
	add := func(detail string) {
		if !seen[detail] {
			seen[detail] = true
			findings = append(findings, review.Finding{Path: rel, Category: "secrets", Detail: detail})
		}
	}

	written, err := scanSlidingStream(ctx, dst, src, rel, limit, 0, func(chunk, _ []byte) {
		if sentinelMatcher != nil && !seen["contains a session sentinel"] && sentinelMatcher.feed(chunk) {
			add("contains a session sentinel")
		}
		for _, m := range matchers {
			detail := "contains secret " + m.name
			if !seen[detail] && m.feed(chunk) {
				add(detail)
			}
		}
	})
	if err != nil {
		return nil, written, err
	}
	return findings, written, nil
}
