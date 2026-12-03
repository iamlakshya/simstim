package egress

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
)

const (
	// maxReceivePackPktLen matches Git's LARGE_PACKET_MAX (65520 bytes).
	maxReceivePackPktLen = 65520
	// maxReceivePackCommands bounds the number of ref update commands parsed
	// from a single git-receive-pack request.
	maxReceivePackCommands = 4096
	// maxReceivePackHeaderBytes caps total pkt-line command section bytes read
	// before the flush-pkt (0000).
	maxReceivePackHeaderBytes = 1 << 20 // 1 MiB
)

// ReceivePackCommand is one ref update command parsed from the pkt-line header
// of a Git smart-HTTP git-receive-pack request (spec 7.2).
type ReceivePackCommand struct {
	OldOID string
	NewOID string
	Ref    string
}

// ExtractGitReceivePackRepo checks whether canonPath targets a Git smart-HTTP
// receive-pack endpoint ("/<owner>/<repo>[.git]/git-receive-pack") and returns
// the normalized repository path ("<owner>/<repo>").
func ExtractGitReceivePackRepo(canonPath string) (string, bool) {
	return extractGitSmartHTTPRepo(canonPath, "/git-receive-pack")
}

func isGitReceivePackRequest(method, canonPath string) bool {
	if !strings.EqualFold(method, http.MethodPost) {
		return false
	}
	_, ok := ExtractGitReceivePackRepo(canonPath)
	return ok
}

// peekReceivePackHeader stream-peeks only the pkt-line ref command header (up
// to the terminating "0000" flush-pkt, capped at maxReceivePackHeaderBytes)
// without buffering the trailing packfile, returning the decoded header bytes
// for validation and a prefix-replaying io.ReadCloser that streams the exact
// original wire body upstream.
func peekReceivePackHeader(body io.ReadCloser, header http.Header) ([]byte, io.ReadCloser, error) {
	encRaw, err := singleContentEncoding(header)
	if err != nil {
		return nil, nil, err
	}
	if body == nil || body == http.NoBody {
		return nil, body, nil
	}
	const rawHeaderSlack = 64 << 10
	rawCap := int64(maxReceivePackHeaderBytes) + rawHeaderSlack
	var rawRec bytes.Buffer
	limitedRaw := &io.LimitedReader{R: io.TeeReader(body, &rawRec), N: rawCap + 1}

	enc := strings.ToLower(strings.TrimSpace(encRaw))
	var (
		src    io.Reader = limitedRaw
		closer io.Closer
	)
	switch enc {
	case "", "identity":
	case "gzip":
		gz, gerr := gzip.NewReader(limitedRaw)
		if gerr != nil {
			if limitedRaw.N == 0 {
				return nil, nil, fmt.Errorf("%w: compressed receive-pack header exceeds %d bytes. Try: push fewer refs at once", ErrBodyTooLarge, rawCap)
			}
			return nil, nil, fmt.Errorf("egress: invalid gzip body: %w. Try: send valid gzip or uncompressed content", gerr)
		}
		closer = gz
		src = gz
	case "deflate":
		rec := &replayOnFailReader{r: limitedRaw, recording: true}
		if zr, zerr := zlib.NewReader(rec); zerr == nil {
			rec.recording = false
			rec.buf.Reset()
			closer = zr
			src = zr
		} else {
			rec.recording = false
			fr := flate.NewReader(io.MultiReader(bytes.NewReader(rec.buf.Bytes()), limitedRaw))
			closer = fr
			src = fr
		}
	default:
		return nil, nil, fmt.Errorf("%w: %q is not supported. Try: use identity, gzip or deflate", ErrUnsupportedEncoding, encRaw)
	}
	if closer != nil {
		defer func() { _ = closer.Close() }()
	}

	headerBytes, perr := readReceivePackHeaderPrefix(src)
	if perr != nil {
		return nil, nil, perr
	}
	if limitedRaw.N == 0 {
		return nil, nil, fmt.Errorf("%w: compressed receive-pack header exceeds %d bytes. Try: push fewer refs at once", ErrBodyTooLarge, rawCap)
	}
	replay := &stackedCloser{
		Reader:  io.MultiReader(bytes.NewReader(rawRec.Bytes()), body),
		closers: []io.Closer{body},
	}
	return headerBytes, replay, nil
}

func readReceivePackHeaderPrefix(src io.Reader) ([]byte, error) {
	var (
		out    bytes.Buffer
		lenBuf [4]byte
	)
	for {
		n, err := io.ReadFull(src, lenBuf[:])
		if n > 0 {
			out.Write(lenBuf[:n])
		}
		if err != nil {
			return out.Bytes(), nil
		}
		if out.Len() > maxReceivePackHeaderBytes {
			return nil, fmt.Errorf("%w: receive-pack command header exceeds %d bytes. Try: push fewer refs at once", ErrBodyTooLarge, maxReceivePackHeaderBytes)
		}
		pktLen, perr := parsePktLineLen(lenBuf[:])
		if perr != nil || pktLen == 0 || pktLen <= 4 || pktLen > maxReceivePackPktLen {
			return out.Bytes(), nil
		}
		payloadLen := pktLen - 4
		if out.Len()+payloadLen > maxReceivePackHeaderBytes {
			return nil, fmt.Errorf("%w: receive-pack command header exceeds %d bytes. Try: push fewer refs at once", ErrBodyTooLarge, maxReceivePackHeaderBytes)
		}
		payload := make([]byte, payloadLen)
		pn, rerr := io.ReadFull(src, payload)
		if pn > 0 {
			out.Write(payload[:pn])
		}
		if rerr != nil {
			return out.Bytes(), nil
		}
	}
}

// ExtractGitInfoRefsRepo checks whether canonPath targets a Git smart-HTTP
// ref-advertisement endpoint ("/<owner>/<repo>[.git]/info/refs") and returns
// the normalized repository path ("<owner>/<repo>").
func ExtractGitInfoRefsRepo(canonPath string) (string, bool) {
	return extractGitSmartHTTPRepo(canonPath, "/info/refs")
}

func extractGitSmartHTTPRepo(canonPath, suffix string) (string, bool) {
	if !strings.HasSuffix(canonPath, suffix) {
		return "", false
	}
	repo := strings.TrimSuffix(canonPath, suffix)
	repo = strings.TrimPrefix(repo, "/")
	repo = strings.TrimSuffix(repo, ".git")
	repo = strings.Trim(repo, "/")
	segs := strings.Split(repo, "/")
	if len(segs) < 2 {
		return "", false
	}
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return "", false
		}
	}
	return strings.Join(segs, "/"), true
}

// ParseReceivePackCommands parses every pkt-line ref update command before the
// terminating flush-pkt ("0000") in a git-receive-pack request body.
//
// It fails closed on malformed pkt-line framing, special packets (delim/end),
// push certificates, unknown directives, invalid OIDs, empty command lists,
// truncation before "0000", or oversized headers.
func ParseReceivePackCommands(r io.Reader) ([]ReceivePackCommand, error) {
	if r == nil {
		return nil, errors.New("receive-pack: empty request body")
	}
	var (
		cmds      []ReceivePackCommand
		totalRead int
		lenBuf    [4]byte
	)
	for {
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return nil, fmt.Errorf("receive-pack: read pkt-line length: %w", err)
		}
		totalRead += 4
		if totalRead > maxReceivePackHeaderBytes {
			return nil, errors.New("receive-pack: command header exceeds size cap")
		}
		pktLen, err := parsePktLineLen(lenBuf[:])
		if err != nil {
			return nil, err
		}
		if pktLen == 0 {
			// Flush-pkt ends the ref update command list; the packfile follows.
			if len(cmds) == 0 {
				return nil, errors.New("receive-pack: no ref update commands before flush-pkt")
			}
			return cmds, nil
		}
		if pktLen <= 4 || pktLen > maxReceivePackPktLen {
			return nil, fmt.Errorf("receive-pack: invalid pkt-line length %d", pktLen)
		}
		payloadLen := pktLen - 4
		totalRead += payloadLen
		if totalRead > maxReceivePackHeaderBytes {
			return nil, errors.New("receive-pack: command header exceeds size cap")
		}
		payload := make([]byte, payloadLen)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, fmt.Errorf("receive-pack: truncated pkt-line payload: %w", err)
		}
		// Only the first command line may carry NUL-separated capabilities.
		if len(cmds) == 0 {
			if nul := bytes.IndexByte(payload, 0); nul >= 0 {
				payload = payload[:nul]
			}
		} else if bytes.IndexByte(payload, 0) >= 0 {
			return nil, errors.New("receive-pack: unexpected NUL byte after first pkt-line")
		}
		line := strings.TrimSuffix(string(payload), "\n")
		cmd, err := parseReceivePackLine(line)
		if err != nil {
			return nil, err
		}
		if len(cmds) >= maxReceivePackCommands {
			return nil, errors.New("receive-pack: too many ref update commands")
		}
		cmds = append(cmds, cmd)
	}
}

func parsePktLineLen(b []byte) (int, error) {
	if len(b) != 4 {
		return 0, errors.New("receive-pack: short pkt-line length")
	}
	for _, c := range b {
		isLowerHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
		if !isLowerHex {
			return 0, fmt.Errorf("receive-pack: non-hex pkt-line length %q", string(b))
		}
	}
	n, err := strconv.ParseInt(string(b), 16, 32)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("receive-pack: invalid pkt-line length %q", string(b))
	}
	return int(n), nil
}

func parseReceivePackLine(line string) (ReceivePackCommand, error) {
	// Strict "<old-oid> <new-oid> <refname>" format; refuses push-cert,
	// shallow, option or extra whitespace so no ref updates can be smuggled.
	parts := strings.Split(line, " ")
	if len(parts) != 3 {
		return ReceivePackCommand{}, fmt.Errorf("receive-pack: invalid command line %q", truncateSafe(line, 80))
	}
	oldOID, newOID, ref := parts[0], parts[1], parts[2]
	if !isGitOID(oldOID) || !isGitOID(newOID) || len(oldOID) != len(newOID) {
		return ReceivePackCommand{}, errors.New("receive-pack: invalid object ID in command")
	}
	if ref == "" || strings.ContainsAny(ref, "\x00\r\n\t ") {
		return ReceivePackCommand{}, errors.New("receive-pack: invalid ref name")
	}
	return ReceivePackCommand{
		OldOID: oldOID,
		NewOID: newOID,
		Ref:    ref,
	}, nil
}

func isGitOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isZeroOID(s string) bool {
	if !isGitOID(s) {
		return false
	}
	for i := range len(s) {
		if s[i] != '0' {
			return false
		}
	}
	return true
}

// ValidateReceivePackCommands verifies that every ref update targets a branch
// strictly under refPrefix ("refs/heads/<brand>/<id>/") and refuses deletes
// (zero new OID), tags and any other ref (spec 7.2).
func ValidateReceivePackCommands(cmds []ReceivePackCommand, refPrefix string) error {
	if len(cmds) == 0 {
		return errors.New("git push contained no ref updates")
	}
	if !strings.HasPrefix(refPrefix, "refs/heads/") || !strings.HasSuffix(refPrefix, "/") || len(refPrefix) <= len("refs/heads/")+1 {
		return errors.New("session branch prefix is not configured, so git push is refused")
	}
	for _, cmd := range cmds {
		if isZeroOID(cmd.NewOID) {
			return fmt.Errorf("deleting ref %q is not allowed (only pushes under %s are permitted)", cmd.Ref, refPrefix)
		}
		if !IsAllowedSessionRef(cmd.Ref, refPrefix) {
			return fmt.Errorf("pushing ref %q is not allowed (only branches under %s are permitted)", cmd.Ref, refPrefix)
		}
	}
	return nil
}

// IsAllowedSessionRef reports whether fullRef starts with refPrefix
// ("refs/heads/<brand>/<id>/") and ends with a safe, non-empty branch suffix.
func IsAllowedSessionRef(fullRef, refPrefix string) bool {
	if refPrefix == "" || !strings.HasPrefix(fullRef, refPrefix) {
		return false
	}
	return ValidGitBranchSuffix(strings.TrimPrefix(fullRef, refPrefix))
}

// IsAllowedSessionBranch reports whether branch starts with branchPrefix
// ("<brand>/<id>/") or "refs/heads/<brand>/<id>/" and has a safe non-empty suffix.
func IsAllowedSessionBranch(branch, branchPrefix string) bool {
	if branchPrefix == "" {
		return false
	}
	b := strings.TrimPrefix(branch, "refs/heads/")
	if !strings.HasPrefix(b, branchPrefix) {
		return false
	}
	return ValidGitBranchSuffix(strings.TrimPrefix(b, branchPrefix))
}

// ValidGitBranchSuffix verifies a branch name suffix after the session prefix
// following git-check-ref-format safety rules.
func ValidGitBranchSuffix(suffix string) bool {
	if suffix == "" || len(suffix) > 200 {
		return false
	}
	if strings.HasPrefix(suffix, "/") || strings.HasSuffix(suffix, "/") ||
		strings.Contains(suffix, "//") || strings.Contains(suffix, "..") ||
		strings.Contains(suffix, "@{") || strings.HasSuffix(suffix, ".") {
		return false
	}
	if strings.ContainsAny(suffix, " \t\r\n\x00~^:?*[\\") {
		return false
	}
	for i := range len(suffix) {
		if suffix[i] < 0x20 || suffix[i] == 0x7f {
			return false
		}
	}
	for seg := range strings.SplitSeq(suffix, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.HasPrefix(seg, ".") || strings.HasSuffix(seg, ".lock") {
			return false
		}
	}
	return true
}

func sessionBranchPrefixFor(sessionID string) string {
	id := strings.TrimSpace(sessionID)
	if id == "" || strings.ContainsAny(id, "/ \t\r\n\x00.") {
		return ""
	}
	return brand.Name + "/" + id + "/"
}

func truncateSafe(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
