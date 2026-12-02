package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
)

type pullStreamResult struct {
	Head    string
	Size    int64
	Empty   bool
	ErrCode string
	ErrMsg  string
}

func pullAuditEntry(sessionID, wallLvl, wallDrv, prefix string, res pullStreamResult, transportErr error) AuditEntry {
	event := "pull"
	detail := fmt.Sprintf("empty=%t size=%d", res.Empty, res.Size)
	if res.Head != "" {
		detail += " head=" + res.Head[:min(len(res.Head), 12)]
	}
	if res.ErrCode != "" || transportErr != nil {
		event = "pull_failed"
		code := res.ErrCode
		if code == "" {
			code = "error"
		}
		detail = "code=" + api.CleanText(code, 64)
		if res.ErrMsg != "" {
			detail += " " + api.CleanText(res.ErrMsg, 200)
		} else if transportErr != nil {
			detail += " " + api.CleanText(transportErr.Error(), 200)
		}
	}
	if prefix != "" {
		detail = prefix + " " + detail
	}
	return AuditEntry{
		Event:   event,
		Session: sessionID,
		Wall:    wallLvl,
		Driver:  wallDrv,
		Detail:  detail,
	}
}

func streamBundleFromLink(ctx context.Context, sess *link.Session, m *host.Manifest, sessionID string, req api.PullBundleArgs, out io.Writer) (pullStreamResult, error) {
	failHeader := func(err error) (pullStreamResult, error) {
		pe := protoErrFrom(err, "error", "Try pulling again.")
		if werr := writePullBundleErr(out, pe); werr != nil {
			return pullStreamResult{ErrCode: pe.Code, ErrMsg: pe.Message}, werr
		}
		return pullStreamResult{ErrCode: pe.Code, ErrMsg: pe.Message}, nil
	}
	maxBytes := req.MaxBytes
	if maxBytes <= 0 {
		maxBytes = host.DefaultPullMaxBytes
	}
	workDir, seedHead, err := host.ResolvePullGuestRepo(m, req.Repo)
	if err != nil {
		return failHeader(err)
	}
	base := trustedPullBase(seedHead, req)
	st, err := sess.Open(ctx, link.KindBundle, guest.BundleHeader{
		Dir:          "out",
		Session:      sessionID,
		WorkDir:      workDir,
		Base:         base,
		Full:         req.Full,
		MaxBytes:     maxBytes,
		IncludeDirty: req.IncludeDirty,
		ProbeOnly:    req.ProbeOnly,
	})
	if err != nil {
		return failHeader(host.UserError("session_gone", "could not open guest bundle stream: "+err.Error(), "Check the session status with ls."))
	}
	defer st.Close()

	guard := startPullDeadlineGuard(ctx, st, out)
	defer guard.close()

	br := bufio.NewReaderSize(st, 64<<10)
	line, err := readBoundedLine(br, maxBundleHdrBytes)
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, os.ErrDeadlineExceeded) {
			guard.armTimeoutHeader()
			return failHeader(host.UserError("timeout", "pull bundle timed out waiting for guest header", "Try pulling again."))
		}
		return failHeader(host.UserError("protocol", "guest closed before sending bundle header", "Try pulling again."))
	}
	var hdr api.PullBundleHeader
	if err := json.Unmarshal(line, &hdr); err != nil {
		return failHeader(host.UserError("protocol", "guest sent an invalid bundle header", "Update the host helper."))
	}
	if hdr.Error != nil {
		cleanErr := cleanGuestError(&proto.Error{
			Code:    hdr.Error.Code,
			Message: hdr.Error.Message,
			Hint:    hdr.Error.Hint,
		}, "git", "bundle pull failed inside the sandbox", "Check the repository in the session.")
		return failHeader(cleanErr)
	}
	cleanHdr, perr := sanitizeGuestBundleHeader(hdr, maxBytes, req.ProbeOnly)
	if perr != nil {
		return failHeader(perr)
	}
	b, err := json.Marshal(cleanHdr)
	if err != nil {
		return pullStreamResult{Head: cleanHdr.Head, ErrCode: "encode_failed", ErrMsg: err.Error()}, fmt.Errorf("encode bundle header: %w", err)
	}
	if _, err := out.Write(append(b, '\n')); err != nil {
		return pullStreamResult{Head: cleanHdr.Head, ErrCode: "write_failed", ErrMsg: err.Error()}, fmt.Errorf("write bundle header: %w", err)
	}
	if cleanHdr.Empty || req.ProbeOnly {
		return pullStreamResult{Head: cleanHdr.Head, Empty: cleanHdr.Empty}, nil
	}
	n, err := io.Copy(out, io.LimitReader(br, cleanHdr.Size))
	if err != nil {
		return pullStreamResult{Head: cleanHdr.Head, Size: n, ErrCode: "stream_failed", ErrMsg: err.Error()}, fmt.Errorf("stream bundle bytes: %w", err)
	}
	if n != cleanHdr.Size {
		return pullStreamResult{Head: cleanHdr.Head, Size: n, ErrCode: "truncated", ErrMsg: fmt.Sprintf("got %d of %d bytes", n, cleanHdr.Size)}, fmt.Errorf("truncated guest bundle: got %d of %d bytes", n, cleanHdr.Size)
	}
	return pullStreamResult{Head: cleanHdr.Head, Size: n}, nil
}

type pullDeadlineGuard struct {
	mu         sync.Mutex
	done       bool
	deadliner  interface{ SetWriteDeadline(time.Time) error }
	stopCancel func() bool
}

func startPullDeadlineGuard(ctx context.Context, st *link.Stream, out io.Writer) *pullDeadlineGuard {
	g := &pullDeadlineGuard{}
	if wd, ok := out.(interface{ SetWriteDeadline(time.Time) error }); ok {
		g.deadliner = wd
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = st.SetDeadline(dl)
		if g.deadliner != nil {
			g.mu.Lock()
			_ = g.deadliner.SetWriteDeadline(dl)
			g.mu.Unlock()
		}
	}
	g.stopCancel = context.AfterFunc(ctx, func() {
		_ = st.Close()
		if g.deadliner != nil {
			g.mu.Lock()
			if !g.done {
				_ = g.deadliner.SetWriteDeadline(time.Now())
			}
			g.mu.Unlock()
		}
	})
	return g
}

func (g *pullDeadlineGuard) armTimeoutHeader() {
	g.stopCancel()
	if g.deadliner != nil {
		g.mu.Lock()
		g.done = true
		_ = g.deadliner.SetWriteDeadline(time.Now().Add(time.Second))
		g.mu.Unlock()
	}
}

func (g *pullDeadlineGuard) close() {
	g.mu.Lock()
	g.done = true
	if g.deadliner != nil {
		_ = g.deadliner.SetWriteDeadline(time.Time{})
	}
	g.mu.Unlock()
	g.stopCancel()
}

func trustedPullBase(seedHead string, req api.PullBundleArgs) string {
	if req.Full {
		return ""
	}
	if req.Base != "" && api.IsValidGitOID(req.Base) {
		return req.Base
	}
	if api.IsValidGitOID(seedHead) {
		return seedHead
	}
	return ""
}

func sanitizeGuestBundleHeader(hdr api.PullBundleHeader, maxBytes int64, probeOnly bool) (api.PullBundleHeader, *proto.Error) {
	if hdr.Repo == nil {
		return api.PullBundleHeader{}, &proto.Error{
			Code:    "protocol",
			Message: "guest bundle reply omitted repository info",
			Hint:    "Check the repository in the session.",
		}
	}
	if hdr.Head != "" && !api.IsValidGitOID(hdr.Head) {
		return api.PullBundleHeader{}, &proto.Error{
			Code:    "protocol",
			Message: "guest sent an invalid commit ID",
			Hint:    "Check the repository in the session.",
		}
	}
	if hdr.CommitHead != "" && !api.IsValidGitOID(hdr.CommitHead) {
		return api.PullBundleHeader{}, &proto.Error{
			Code:    "protocol",
			Message: "guest sent an invalid commit head ID",
			Hint:    "Check the repository in the session.",
		}
	}
	if hdr.BundleRef != "" && !isSafeBundleRef(hdr.BundleRef) {
		return api.PullBundleHeader{}, &proto.Error{
			Code:    "protocol",
			Message: "guest sent an invalid bundle ref",
			Hint:    "Check the repository in the session.",
		}
	}
	dirty := max(hdr.Repo.Dirty, 0)
	commits := max(hdr.Commits, 0)
	out := api.PullBundleHeader{
		Repo: &api.RepoInfo{
			Root:   api.CleanText(hdr.Repo.Root, 512),
			Main:   api.CleanText(hdr.Repo.Main, 512),
			Branch: api.CleanText(hdr.Repo.Branch, 256),
			Dirty:  dirty,
		},
		Head:       hdr.Head,
		CommitHead: hdr.CommitHead,
		BundleRef:  hdr.BundleRef,
		Commits:    commits,
		HasDirty:   hdr.HasDirty,
		Full:       hdr.Full,
		Empty:      hdr.Empty,
	}
	if hdr.Empty || probeOnly {
		return out, nil
	}
	if hdr.Size <= 0 {
		return api.PullBundleHeader{}, &proto.Error{
			Code:    "protocol",
			Message: "guest sent an empty bundle",
			Hint:    "Try pulling again.",
		}
	}
	if hdr.Size > maxBytes {
		return api.PullBundleHeader{}, &proto.Error{
			Code:    "pull_too_big",
			Message: fmt.Sprintf("the git bundle is %d bytes, above the %d-byte limit", hdr.Size, maxBytes),
			Hint:    "Push the branch to a shared remote, or raise sandbox.pull_max in config.toml.",
		}
	}
	out.Size = hdr.Size
	return out, nil
}

func isSafeBundleRef(ref string) bool {
	if !strings.HasPrefix(ref, "refs/") || len(ref) > 256 {
		return false
	}
	for _, r := range ref {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	if api.CleanText(ref, 256) != ref {
		return false
	}
	if strings.Contains(ref, "..") || strings.ContainsAny(ref, " \t\r\n\x00~^:?*[\\") {
		return false
	}
	return true
}

func readBoundedLine(r *bufio.Reader, limit int) ([]byte, error) {
	var buf []byte
	for {
		chunk, isPrefix, err := r.ReadLine()
		if err != nil {
			return nil, fmt.Errorf("read bundle header line: %w", err)
		}
		if len(buf)+len(chunk) > limit {
			return nil, errors.New("header line too long")
		}
		buf = append(buf, chunk...)
		if !isPrefix {
			return buf, nil
		}
	}
}

func protoErrFrom(err error, fallbackCode, fallbackHint string) *proto.Error {
	var existing *proto.Error
	if errors.As(err, &existing) && existing != nil {
		return existing
	}
	return &proto.Error{Code: fallbackCode, Message: err.Error(), Hint: fallbackHint}
}

func writePullBundleErr(out io.Writer, err error) error {
	pe := protoErrFrom(err, "error", "Try pulling again.")
	hdr := api.PullBundleHeader{
		Error: &struct {
			Code    string `json:"code"`
			Message string `json:"message"`
			Hint    string `json:"hint,omitempty"`
		}{Code: pe.Code, Message: pe.Message, Hint: pe.Hint},
	}
	b, merr := json.Marshal(hdr)
	if merr != nil {
		return fmt.Errorf("encode pull bundle error header: %w", merr)
	}
	if _, werr := out.Write(append(b, '\n')); werr != nil {
		return fmt.Errorf("write pull bundle error header: %w", werr)
	}
	return nil
}
