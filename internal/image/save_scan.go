package image

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/redact"
)

const (
	minRawSecretScanLen = redact.MinSecretLen
	minB64SecretScanLen = redact.MinSecretLen
	scanChunkSize       = 64 << 10
)

type secretNeedle struct {
	name   string
	needle []byte
}

// SecretScanner scans regular file streams for session secret values, sentinels
// and decoy values in raw form and standard base64 at all three byte alignments
// (isolation spec 21.3 step 5). Findings never expose secret values.
type SecretScanner struct {
	needles     []secretNeedle
	unscannable []string
	maxLen      int
	scanBuf     []byte
}

// NewSecretScanner constructs a streaming scanner from maps of name -> value
// for secrets, sentinels and decoys. Non-empty values shorter than
// redact.MinSecretLen are recorded so Validate and CopyAndScan fail closed
// rather than silently allowing an unscannable secret into a saved image.
// Callers should defer sc.Clear().
func NewSecretScanner(groups ...map[string]string) *SecretScanner {
	sc := &SecretScanner{}
	seen := map[string]bool{}
	seenUnscannable := map[string]bool{}
	for _, g := range groups {
		if len(g) == 0 {
			continue
		}
		names := make([]string, 0, len(g))
		for k := range g {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, name := range names {
			val := g[name]
			if len(val) == 0 {
				continue
			}
			if len(val) < minRawSecretScanLen {
				if !seenUnscannable[name] {
					seenUnscannable[name] = true
					sc.unscannable = append(sc.unscannable, name)
				}
				continue
			}
			for _, form := range secretScanForms([]byte(val)) {
				key := name + "\x00" + string(form)
				if seen[key] {
					continue
				}
				seen[key] = true
				sc.needles = append(sc.needles, secretNeedle{name: name, needle: form})
				if len(form) > sc.maxLen {
					sc.maxLen = len(form)
				}
			}
		}
	}
	return sc
}

// Validate returns an image_secret error if any configured secret, sentinel or
// decoy value was too short (< redact.MinSecretLen) to scan safely without
// false positives across an OS root filesystem.
func (sc *SecretScanner) Validate() error {
	if sc == nil || len(sc.unscannable) == 0 {
		return nil
	}
	return &Error{
		Code:    CodeSecret,
		Message: fmt.Sprintf("secret %s is shorter than %d bytes and cannot be scanned safely, so image save stopped and kept nothing", sc.unscannable[0], minRawSecretScanLen),
		Hint:    "Unset or replace the short secret with a longer value before saving an image.",
	}
}

// secretScanForms returns the raw bytes of val plus its standard base64 forms
// across all three byte alignments (offset 0, 1 and 2 mod 3) so a secret
// embedded at any offset inside a base64-encoded blob is detected.
func secretScanForms(val []byte) [][]byte {
	var out [][]byte
	seen := map[string]bool{}
	add := func(b []byte) {
		if len(b) == 0 {
			return
		}
		s := string(b)
		if seen[s] {
			return
		}
		seen[s] = true
		out = append(out, bytes.Clone(b))
	}

	add(val)

	// Exact standalone base64 (with padding).
	fullB64 := []byte(base64.StdEncoding.EncodeToString(val))
	if len(fullB64) >= minB64SecretScanLen {
		add(fullB64)
	}

	// Alignment-invariant standard base64 cores for offsets 0, 1 and 2 mod 3.
	for pad := range 3 {
		buf := make([]byte, pad+len(val))
		copy(buf[pad:], val)
		enc := base64.StdEncoding.EncodeToString(buf)
		clear(buf)

		start := 0
		switch pad {
		case 1:
			start = 2
		case 2:
			start = 3
		}
		end := len(enc)
		switch len(buf) % 3 {
		case 1:
			end -= 3
		case 2:
			end -= 2
		}
		if end-start >= minB64SecretScanLen {
			add([]byte(enc[start:end]))
		}
	}
	return out
}

// Empty reports whether the scanner has no needles or unscannable secrets.
func (sc *SecretScanner) Empty() bool {
	return sc == nil || (len(sc.needles) == 0 && len(sc.unscannable) == 0)
}

// ScanBytes scans an in-memory metadata or content slice (such as a path,
// symlink target or preserved xattr value) for configured secrets, sentinels
// and decoys. Pass an empty filePath when scanning the entry path itself so
// the error message never echoes a secret embedded in the filename.
func (sc *SecretScanner) ScanBytes(filePath string, data []byte) error {
	if err := sc.Validate(); err != nil {
		return err
	}
	if sc.Empty() || len(data) == 0 {
		return nil
	}
	if matched := sc.matchSlice(data); matched != "" {
		return imageSecretError(filePath, matched)
	}
	return nil
}

// Clear wipes every secret needle held in memory.
func (sc *SecretScanner) Clear() {
	if sc == nil {
		return
	}
	for i := range sc.needles {
		clear(sc.needles[i].needle)
		sc.needles[i].needle = nil
	}
	clear(sc.needles)
	sc.needles = nil
	sc.unscannable = nil
	clear(sc.scanBuf)
	sc.scanBuf = nil
	sc.maxLen = 0
}

// CopyAndScan copies n bytes from r to w while streaming them through the
// scanner using a sliding overlap window. On match (or if an unscannable short
// secret was configured) it returns an image_secret *Error naming only the
// secret key (never the value).
func (sc *SecretScanner) CopyAndScan(filePath string, w io.Writer, r io.Reader, n int64) (int64, error) {
	if err := sc.Validate(); err != nil {
		return 0, err
	}
	if sc.Empty() || n == 0 {
		copied, err := io.CopyN(w, r, n)
		if err != nil {
			return copied, fmt.Errorf("copy %s: %w", filePath, err)
		}
		return copied, nil
	}
	overlap := max(sc.maxLen-1, 0)
	buf := sc.buffer(overlap + scanChunkSize)
	defer clear(buf)

	var (
		copied  int64
		tailLen int
	)
	for copied < n {
		want := int(min(n-copied, scanChunkSize))
		nr, rerr := r.Read(buf[tailLen : tailLen+want])
		if nr > 0 {
			nw, nextTail, err := sc.writeCheckedChunk(filePath, w, buf, tailLen, nr, overlap)
			copied += nw
			tailLen = nextTail
			if err != nil {
				return copied, err
			}
		}
		if rerr != nil {
			if rerr == io.EOF && copied == n {
				break
			}
			return copied, fmt.Errorf("read %s: %w", filePath, rerr)
		}
	}
	return copied, nil
}

func (sc *SecretScanner) writeCheckedChunk(filePath string, w io.Writer, buf []byte, tailLen, nr, overlap int) (int64, int, error) {
	window := buf[:tailLen+nr]
	if matched := sc.matchSlice(window); matched != "" {
		return 0, tailLen, imageSecretError(filePath, matched)
	}
	nw, werr := w.Write(buf[tailLen : tailLen+nr])
	if werr != nil {
		return int64(nw), tailLen, fmt.Errorf("write %s: %w", filePath, werr)
	}
	if nw != nr {
		return int64(nw), tailLen, io.ErrShortWrite
	}
	return int64(nw), shiftOverlap(buf, window, overlap), nil
}

func shiftOverlap(buf, window []byte, overlap int) int {
	if overlap <= 0 {
		return 0
	}
	if len(window) > overlap {
		copy(buf[:overlap], window[len(window)-overlap:])
		return overlap
	}
	return len(window)
}

func (sc *SecretScanner) buffer(need int) []byte {
	if len(sc.scanBuf) < need {
		clear(sc.scanBuf)
		sc.scanBuf = make([]byte, need)
	}
	return sc.scanBuf[:need]
}

func (sc *SecretScanner) matchSlice(data []byte) string {
	for _, n := range sc.needles {
		if bytes.Contains(data, n.needle) {
			return n.name
		}
	}
	return ""
}

func imageSecretError(filePath, secretName string) *Error {
	p := strings.TrimSpace(filePath)
	if p == "" {
		return &Error{
			Code:    CodeSecret,
			Message: fmt.Sprintf("a path in the saved image holds the value of %s, so image save stopped and kept nothing", secretName),
			Hint:    "Remove it from the session, then save again.",
		}
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return &Error{
		Code:    CodeSecret,
		Message: fmt.Sprintf("%s holds the value of %s, so image save stopped and kept nothing", p, secretName),
		Hint:    "Remove it from the session, then save again.",
	}
}
