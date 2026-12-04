package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

const (
	pullStreamTimeout      = 3 * time.Minute
	maxBundleHdrBytes      = 64 << 10
	maxPulledCommits       = host.MaxPulledCommits
	maxPulledManifestBytes = 8 << 20
)

// PullBundle streams a git bundle for walled session m strictly from inside
// the session's wall over link.KindBundle (isolation spec 6.10, 7.1). If the
// supervisor is running, it asks the live supervisor over paths.Socket(m.ID).
// If the session is stopped, it boots a temporary bundle-only sandbox (no
// agent, no holder, no egress, no secrets, leaving the session stopped), pulls
// the bundle, and destroys the temporary sandbox.
func PullBundle(m *host.Manifest, req api.PullBundleArgs, out io.Writer) error {
	if m == nil || (!isWalledSandboxManifest(m) && m.SandboxOf == "") {
		return writePullBundleErr(out, host.UserError("bad_request", "session is not walled", "Update the host helper."))
	}
	if req.Base != "" && !api.IsValidGitOID(req.Base) {
		return writePullBundleErr(out, host.UserError("bad_request", "invalid base commit ID", "Update the client."))
	}
	if dialed, err := pullFromRunningSupervisor(m.ID, req, out); dialed {
		return err
	}

	rootID := sandboxRootID(m)
	if !api.ValidSessionID(rootID) {
		return writePullBundleErr(out, host.UserError("not_found", "no session "+rootID, "List sessions to find its ID."))
	}
	unlock, err := host.LockSessionWait(rootID, 5*time.Second)
	if err != nil {
		return writePullBundleErr(out, err)
	}
	defer unlock()

	primary, err := host.LoadManifest(rootID)
	if err != nil {
		return writePullBundleErr(out, host.UserError("not_found", "no session "+rootID, "List sessions to find its ID."))
	}
	if !isWalledSandboxManifest(primary) {
		return writePullBundleErr(out, host.UserError("bad_request", "session is not walled", "Update the host helper."))
	}
	target := primary
	if rootID != m.ID {
		child, cerr := host.LoadManifest(m.ID)
		if cerr != nil {
			return writePullBundleErr(out, host.UserError("not_found", "no session "+m.ID, "List sessions to find its ID."))
		}
		if child.Wall == nil {
			wallCopy := *primary.Wall
			child.Wall = &wallCopy
		}
		target = child
	}
	if dialed, err := pullFromRunningSupervisor(target.ID, req, out); dialed {
		return err
	}
	return pullFromStoppedSandboxLocked(primary, target, req, out)
}

func pullFromRunningSupervisor(id string, req api.PullBundleArgs, out io.Writer) (dialed bool, err error) {
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, dialErr := d.DialContext(context.Background(), "unix", paths.Socket(id))
	if dialErr != nil {
		return false, nil
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	w := proto.NewWriter(conn)
	r := bufio.NewReaderSize(conn, 64<<10)
	if err := w.WriteJSON(proto.THello, proto.Hello{
		Magic:    proto.Magic,
		Protocol: version.Protocol,
		Version:  version.Version,
		Role:     "bridge",
	}); err != nil {
		return true, writePullBundleErr(out, host.UserError("session_gone", "could not reach the session supervisor", "Check the session status with ls."))
	}
	hf, err := proto.Read(r)
	if err != nil || hf.Type != proto.THello {
		return true, writePullBundleErr(out, host.UserError("session_gone", "the session supervisor did not answer", "Check the session status with ls."))
	}
	rawArgs, _ := json.Marshal(req)
	if err := w.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: "pull.bundle", Args: rawArgs}); err != nil {
		return true, writePullBundleErr(out, host.UserError("session_gone", "could not request bundle from supervisor", "Try again."))
	}
	rf, err := proto.Read(r)
	if err != nil || rf.Type != proto.TResponse {
		return true, writePullBundleErr(out, host.UserError("session_gone", "the session supervisor closed before replying", "Try again."))
	}
	var resp proto.Response
	if err := json.Unmarshal(rf.Payload, &resp); err != nil {
		return true, writePullBundleErr(out, host.UserError("protocol", "invalid pull reply from supervisor", "Update the host helper."))
	}
	if !resp.OK {
		pe := resp.Error
		if pe == nil {
			pe = &proto.Error{Code: "git", Message: "bundle pull failed", Hint: "Try again."}
		}
		return true, writePullBundleErr(out, pe)
	}
	_ = conn.SetDeadline(time.Now().Add(pullStreamTimeout))
	if _, err := io.Copy(out, r); err != nil {
		return true, fmt.Errorf("relay bundle from supervisor: %w", err)
	}
	return true, nil
}

// handlePullBundle serves a "pull.bundle" request on the live supervisor socket
// by opening link.KindBundle to guest init and streaming the validated header
// and capped bundle bytes back over conn.
func (s *Supervisor) handlePullBundle(sessionID string, conn net.Conn, w *proto.Writer, req proto.Request) bool {
	fail := func(code, msg, hint string) bool {
		writeResponseError(w, req.ID, code, msg, hint)
		return false
	}
	if s.link == nil {
		return fail("sandbox_stopped", "the sandbox link is not running", "Resume the session and try again.")
	}
	var args api.PullBundleArgs
	if len(req.Args) > 0 {
		if err := json.Unmarshal(req.Args, &args); err != nil {
			return fail("bad_request", "the pull.bundle request is not valid JSON", "Update the client.")
		}
	}
	if args.Base != "" && !api.IsValidGitOID(args.Base) {
		return fail("bad_request", "invalid base commit ID", "Update the client.")
	}
	s.mu.Lock()
	sess := s.sessions[sessionID]
	if sess == nil || sess.starting || sess.m == nil {
		s.mu.Unlock()
		return fail("not_found", "session not in sandbox", "List sessions with ls.")
	}
	mCopy := snapshotManifest(sess.m)
	wallLvl, wallDrv := "", ""
	if mCopy.Wall != nil {
		wallLvl, wallDrv = mCopy.Wall.Level, mCopy.Wall.Driver
	} else if s.m != nil && s.m.Wall != nil {
		wallLvl, wallDrv = s.m.Wall.Level, s.m.Wall.Driver
	}
	s.mu.Unlock()

	if err := w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true}); err != nil {
		return true
	}

	ctx, cancel := context.WithTimeout(context.Background(), pullStreamTimeout)
	defer cancel()
	res, streamErr := streamBundleFromLink(ctx, s.link, &mCopy, mCopy.ID, args, conn)
	s.audit.Record(pullAuditEntry(sessionID, wallLvl, wallDrv, "", res, streamErr))
	return true
}

// handlePulled records commit OIDs pulled to the user's laptop in the live
// supervisor's manifest and audit log (isolation spec 6.10). The entire
// dedup, cap check, persistence and rollback transaction is serialised under
// s.pulledMu so concurrent requests never observe uncommitted OIDs.
func (s *Supervisor) handlePulled(sessionID string, w *proto.Writer, req proto.Request) {
	var args struct {
		Commits []string `json:"commits"`
	}
	if err := json.Unmarshal(req.Args, &args); err != nil {
		writeResponseError(w, req.ID, "bad_request", "the pulled request is not valid JSON", "Update the client.")
		return
	}
	valid := make([]string, 0, len(args.Commits))
	for _, c := range args.Commits {
		if !api.IsValidGitOID(c) {
			writeResponseError(w, req.ID, "bad_request", "invalid commit ID in pulled request", "Update the client.")
			return
		}
		valid = append(valid, c)
	}
	if len(valid) == 0 {
		writeResponse(w, req.ID, map[string]bool{"ok": true}, nil)
		return
	}

	s.pulledMu.Lock()
	defer s.pulledMu.Unlock()

	added, perr := s.preparePulledAdditions(sessionID, valid)
	if perr != nil {
		writeResponse(w, req.ID, nil, perr)
		return
	}
	if len(added) == 0 {
		writeResponse(w, req.ID, map[string]bool{"ok": true}, nil)
		return
	}
	if err := s.commitPulledAdditions(sessionID, added); err != nil {
		writeResponseError(w, req.ID, "save_failed", "could not save pulled commits: "+err.Error(), "Check disk space and permissions on the host.")
		return
	}
	s.audit.Record(AuditEntry{
		Event:   "pulled",
		Session: sessionID,
		Detail:  api.CleanText(strings.Join(added, ","), maxDetailRunes),
	})
	writeResponse(w, req.ID, map[string]bool{"ok": true}, nil)
}

func (s *Supervisor) preparePulledAdditions(sessionID string, valid []string) ([]string, *proto.Error) {
	s.mu.Lock()
	if s.stopping || s.ended {
		s.mu.Unlock()
		return nil, &proto.Error{Code: "sandbox_stopped", Message: "the sandbox is stopping", Hint: "Record pulled commits after restarting the session."}
	}
	sess := s.sessions[sessionID]
	if sess == nil || sess.starting || sess.ended || sess.m == nil {
		s.mu.Unlock()
		return nil, &proto.Error{Code: "not_found", Message: "session not in sandbox", Hint: "List sessions with ls."}
	}
	existing := make(map[string]struct{}, len(sess.m.Pulled)+len(valid))
	for _, oid := range sess.m.Pulled {
		existing[oid] = struct{}{}
	}
	var added []string
	for _, c := range valid {
		if _, ok := existing[c]; ok {
			continue
		}
		existing[c] = struct{}{}
		added = append(added, c)
	}
	if len(added) == 0 {
		s.mu.Unlock()
		return nil, nil
	}
	if len(sess.m.Pulled)+len(added) > maxPulledCommits {
		s.mu.Unlock()
		return nil, &proto.Error{
			Code:    "pulled_limit",
			Message: fmt.Sprintf("pulled commit history exceeds the %d-entry manifest limit", maxPulledCommits),
			Hint:    "Start a fresh session after pulling your work.",
		}
	}
	cp := snapshotManifest(sess.m)
	s.mu.Unlock()

	cp.Pulled = append(cp.Pulled, added...)
	encoded, err := json.MarshalIndent(&cp, "", "  ")
	if err != nil || len(encoded) > maxPulledManifestBytes {
		return nil, &proto.Error{
			Code:    "pulled_limit",
			Message: fmt.Sprintf("recording pulled commits would exceed the %d-byte manifest limit", maxPulledManifestBytes),
			Hint:    "Start a fresh session after pulling your work.",
		}
	}
	return added, nil
}

func (s *Supervisor) commitPulledAdditions(sessionID string, added []string) error {
	s.mu.Lock()
	sess := s.sessions[sessionID]
	if sess == nil || sess.starting || sess.ended || sess.m == nil || s.stopping || s.ended {
		s.mu.Unlock()
		return fmt.Errorf("session %s is no longer active", sessionID)
	}
	sess.m.Pulled = append(sess.m.Pulled, added...)
	s.mu.Unlock()

	var saveErr error
	if sessionID == s.id {
		saveErr = s.saveStrict()
	} else {
		saveErr = s.saveChildStrict(sessionID)
	}
	if saveErr == nil {
		return nil
	}

	addedSet := make(map[string]struct{}, len(added))
	for _, oid := range added {
		addedSet[oid] = struct{}{}
	}
	s.mu.Lock()
	if cur := s.sessions[sessionID]; cur != nil && cur.m != nil {
		cur.m.Pulled = slices.DeleteFunc(cur.m.Pulled, func(oid string) bool {
			_, ok := addedSet[oid]
			return ok
		})
	}
	s.mu.Unlock()
	return saveErr
}
