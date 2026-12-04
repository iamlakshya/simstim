package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/wall"
)

const (
	defaultForkFreezeMaxMS = 5000
	forkFreezeCallTimeout  = 10 * time.Second
)

// handleForkCopy serves the trusted host-helper "fork.copy" socket request:
// it freezes the running sandbox, copies its workspace/disk and state into each
// child session directory (reflink where available, else sparse copy), renews
// microvm freezes before max_ms elapses, deletes unfinished copies on any error
// or failed renewal, thaws the source, and returns the parent's merged live
// policy TOML so children inherit live grants (isolation spec 6.5).
func (s *Supervisor) handleForkCopy(w *proto.Writer, req proto.Request) {
	s.handleForkCopyContext(context.Background(), w, req)
}

func (s *Supervisor) handleForkCopyConn(conn net.Conn, r *bufio.Reader, w *proto.Writer, req proto.Request) {
	reqCtx, cancelReq := context.WithCancel(context.Background())
	defer cancelReq()

	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		if r != nil {
			_, _ = r.ReadByte()
			cancelReq()
		}
	}()

	s.handleForkCopyContext(reqCtx, w, req)

	if conn != nil {
		_ = conn.SetReadDeadline(time.Now())
	}
	<-watchDone
}

func (s *Supervisor) handleForkCopyContext(parentCtx context.Context, w *proto.Writer, req proto.Request) {
	fail := func(code, msg, hint string) {
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: &proto.Error{Code: code, Message: msg, Hint: hint}})
	}
	var a host.ForkCopyRequest
	if err := json.Unmarshal(req.Args, &a); err != nil || len(a.Children) == 0 {
		fail("bad_request", "fork.copy requires one or more child session IDs", "Update the host helper.")
		return
	}
	for _, cid := range a.Children {
		if !api.ValidSessionID(cid) {
			fail("bad_request", "invalid child session ID "+api.CleanText(cid, 64), "Update the host helper.")
			return
		}
	}

	s.forkMu.Lock()
	defer s.forkMu.Unlock()

	s.mu.Lock()
	if s.ended || s.stopping {
		s.mu.Unlock()
		fail("sandbox_stopped", "the source sandbox is stopping or has stopped", "Try forking again once it has stopped.")
		return
	}
	parentSnap := snapshotManifest(s.m)
	driver := ""
	if parentSnap.Wall != nil {
		driver = parentSnap.Wall.Driver
	}
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(parentCtx, 10*time.Minute)
	defer cancel()

	policyTOML, liveLayers, perr := s.snapshotPolicyForFork(ctx, &parentSnap)
	if perr != nil {
		fail("bad_policy", "could not rebuild session policy for fork: "+perr.Error(), "Check the session policy layers before forking.")
		return
	}

	ownAccount := parentSnap.Wall != nil && parentSnap.Wall.OwnAccount
	copyFn := s.opt.ForkCopyFunc
	if copyFn == nil {
		copyFn = func(parent *host.Manifest, childID string, onProgress func() error) error {
			return host.CopyForkSessionDataContext(ctx, parent, childID, onProgress)
		}
	}

	thaw, onProgress, renewStop, renewErr, ferr := s.freezeForFork(ctx, driver)
	if ferr != nil {
		cleanErr := s.cleanupForkChildren(ctx, a.Children, nil, ownAccount)
		msg := ferr.Message
		if cleanErr != nil {
			msg += " (cleanup failed: " + cleanErr.Error() + ")"
		}
		s.audit.Record(AuditEntry{Event: "fork_failed", Session: s.id, Detail: api.CleanText(msg, maxDetailRunes)})
		fail(ferr.Code, msg, ferr.Hint)
		return
	}
	defer thaw()

	copiedSlotChildren, copyErr := copyForkChildren(ctx, copyFn, &parentSnap, a.Children, ownAccount, onProgress)
	if renewStop != nil {
		renewStop()
	}
	if copyErr == nil && renewErr != nil {
		copyErr = renewErr()
	}
	thaw()
	if copyErr != nil {
		cleanErr := s.cleanupForkChildren(ctx, a.Children, copiedSlotChildren, ownAccount)
		code := "fork_failed"
		if errors.Is(copyErr, errFreezeRenewFailed) {
			code = "freeze_failed"
		}
		msg := "fork copy failed: " + copyErr.Error()
		if cleanErr != nil {
			msg += " (cleanup failed: " + cleanErr.Error() + ")"
		}
		s.audit.Record(AuditEntry{Event: "fork_failed", Session: s.id, Detail: api.CleanText(msg, maxDetailRunes)})
		fail(code, msg, "Check free disk space and try again.")
		return
	}

	if ctx.Err() != nil {
		_ = s.cleanupForkChildren(ctx, a.Children, copiedSlotChildren, ownAccount)
		s.audit.Record(AuditEntry{Event: "fork_failed", Session: s.id, Detail: "fork copy cancelled by caller"})
		return
	}

	res, _ := json.Marshal(host.ForkCopyResponse{Copied: true, PolicyTOML: policyTOML, Layers: liveLayers})
	if werr := w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res}); werr != nil {
		_ = s.cleanupForkChildren(ctx, a.Children, copiedSlotChildren, ownAccount)
		s.audit.Record(AuditEntry{Event: "fork_failed", Session: s.id, Detail: api.CleanText("fork copy reply failed: "+werr.Error(), maxDetailRunes)})
		return
	}
	s.audit.Record(AuditEntry{Event: "fork", Session: s.id, Detail: strings.Join(a.Children, ",")})
}

func copyForkChildren(
	ctx context.Context,
	copyFn func(parent *host.Manifest, childID string, onProgress func() error) error,
	parentSnap *host.Manifest,
	children []string,
	ownAccount bool,
	onProgress func() error,
) ([]string, error) {
	var copiedSlotChildren []string
	for _, cid := range children {
		if err := ctx.Err(); err != nil {
			return copiedSlotChildren, err
		}
		if ownAccount {
			copiedSlotChildren = append(copiedSlotChildren, cid)
		}
		if err := copyFn(parentSnap, cid, onProgress); err != nil {
			return copiedSlotChildren, err
		}
	}
	return copiedSlotChildren, nil
}

func (s *Supervisor) cleanupForkChildren(ctx context.Context, children, copiedSlotChildren []string, ownAccount bool) error {
	copied := make(map[string]bool, len(copiedSlotChildren))
	for _, cid := range copiedSlotChildren {
		copied[cid] = true
	}
	var errs []error
	for _, cid := range children {
		if ownAccount && copied[cid] {
			dctx, dcancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			err := host.LauncherDestroy(dctx, cid)
			dcancel()
			if err != nil {
				// Keep SessionDir(cid) intact so the manifest still tracks the
				// root-owned slot disk for prune, purge, or rm.
				if s.log != nil {
					s.log.Warn("fork rollback destroy slot disk failed", "child", cid, "err", err)
				}
				errs = append(errs, fmt.Errorf("destroy slot disk for %s: %w", cid, err))
				continue
			}
		}
		if err := os.RemoveAll(paths.SessionDir(cid)); err != nil {
			if s.log != nil {
				s.log.Warn("fork rollback remove session dir failed", "child", cid, "err", err)
			}
			errs = append(errs, fmt.Errorf("remove session dir for %s: %w", cid, err))
		}
	}
	return errors.Join(errs...)
}

func (s *Supervisor) freezeForFork(ctx context.Context, driver string) (thaw func(), onProgress func() error, renewStop func(), renewErr func() error, perr *proto.Error) {
	var (
		thawOnce   sync.Once
		thawAction func()
	)
	thaw = func() {
		if thawAction != nil {
			thawOnce.Do(thawAction)
		}
	}
	if isMicroVMDriver(driver) {
		maxMS := s.opt.ForkFreezeMaxMS
		if maxMS <= 0 {
			maxMS = defaultForkFreezeMaxMS
		}
		fctx, fcancel := context.WithTimeout(ctx, forkFreezeCallTimeout)
		resp, err := s.ctlCall(fctx, "freeze", guest.FreezeReq{MaxMS: maxMS})
		fcancel()
		if err != nil || !resp.OK {
			msg := "guest freeze failed"
			if err != nil {
				msg = "guest freeze failed: " + err.Error()
			} else if resp.Error != nil && resp.Error.Message != "" {
				msg = resp.Error.Message
			}
			return thaw, nil, nil, nil, &proto.Error{Code: "freeze_failed", Message: msg, Hint: "Retry the fork once guest disk I/O settles."}
		}
		thawAction = func() {
			tctx, tcancel := context.WithTimeout(context.WithoutCancel(ctx), forkFreezeCallTimeout)
			defer tcancel()
			_, _ = s.ctlCall(tctx, "thaw", map[string]any{})
		}
		renewStop, renewErr = s.startFreezeRenewer(ctx, maxMS, nil)
		onProgress = func() error {
			if err := renewErr(); err != nil {
				return err
			}
			return ctx.Err()
		}
		return thaw, onProgress, renewStop, renewErr, nil
	}
	if f, ok := s.sb.(wall.Freezer); ok {
		fctx, fcancel := context.WithTimeout(ctx, forkFreezeCallTimeout)
		err := f.Freeze(fctx)
		fcancel()
		if err != nil {
			return thaw, nil, nil, nil, &proto.Error{
				Code:    "freeze_failed",
				Message: "freeze sandbox failed: " + err.Error(),
				Hint:    "Retry the fork or stop the session before forking.",
			}
		}
		thawAction = func() { _ = f.Thaw() }
	}
	return thaw, func() error { return ctx.Err() }, nil, nil, nil
}

var errFreezeRenewFailed = errors.New("microvm freeze renewal failed")

// startFreezeRenewer sends ctl "freeze" renewals every max_ms/2 while a microvm
// disk copy is in progress so the guest watchdog never thaws mid-copy. If any
// renewal fails, the error is latched immediately and onFail (when non-nil) is
// invoked so the in-flight copy aborts without waiting out its timeout
// (isolation spec 6.5).
func (s *Supervisor) startFreezeRenewer(parentCtx context.Context, maxMS int, onFail func()) (stop func(), checkErr func() error) {
	interval := time.Duration(maxMS/2) * time.Millisecond
	if interval < 15*time.Millisecond {
		interval = 15 * time.Millisecond
	}
	done := make(chan struct{})
	stopped := make(chan struct{})

	var (
		mu       sync.Mutex
		latched  error
		stopOnce sync.Once
	)
	setErr := func(err error) {
		mu.Lock()
		first := latched == nil
		if first {
			latched = err
		}
		mu.Unlock()
		if first && onFail != nil {
			onFail()
		}
	}
	checkErr = func() error {
		mu.Lock()
		defer mu.Unlock()
		return latched
	}

	go func() {
		defer close(stopped)
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-parentCtx.Done():
				setErr(fmt.Errorf("%w: %w", errFreezeRenewFailed, parentCtx.Err()))
				return
			case <-t.C:
				rctx, rcancel := context.WithTimeout(parentCtx, forkFreezeCallTimeout)
				resp, err := s.ctlCall(rctx, "freeze", guest.FreezeReq{MaxMS: maxMS, Renew: true})
				rcancel()
				if err != nil {
					setErr(fmt.Errorf("%w: %w", errFreezeRenewFailed, err))
					return
				}
				if !resp.OK {
					msg := "guest refused freeze renewal"
					if resp.Error != nil && resp.Error.Message != "" {
						msg = resp.Error.Message
					}
					setErr(fmt.Errorf("%w: %s", errFreezeRenewFailed, msg))
					return
				}
				var fr guest.FreezeResp
				if uerr := json.Unmarshal(resp.Result, &fr); uerr != nil || !fr.Frozen || !fr.Renewed {
					setErr(fmt.Errorf("%w: guest freeze expired before renewal", errFreezeRenewFailed))
					return
				}
			}
		}
	}()

	stop = func() {
		stopOnce.Do(func() {
			close(done)
			<-stopped
		})
	}
	return stop, checkErr
}

// snapshotPolicyForFork returns the parent's fork-safe PolicyTOML and (when
// layered) cloned policy layers merged with active, non-once, non-expired
// session-layer grants from the live egress process (isolation spec 6.5).
func (s *Supervisor) snapshotPolicyForFork(ctx context.Context, parent *host.Manifest) (string, []api.Layer, error) {
	var snap api.PolicySnapshot
	haveSnap := false
	if s.egress != nil {
		pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		got, err := s.egress.PolicySnapshot(pctx)
		cancel()
		if err != nil {
			return "", nil, fmt.Errorf("snapshot live egress policy: %w", err)
		}
		snap = got
		haveSnap = true
	}
	now := time.Now()
	if len(parent.Layers) > 0 {
		var (
			liveLayers []api.Layer
			err        error
		)
		if haveSnap {
			liveLayers, err = host.MergeLiveSessionRulesIntoLayers(parent.Layers, snap.Rules, now)
			if err != nil {
				return "", nil, err
			}
		} else {
			liveLayers = host.CloneLayersForFork(parent.Layers, now)
		}
		tmp := *parent
		tmp.Layers = liveLayers
		tomlDoc, err := host.RebuildPolicyTOML(&tmp)
		if err != nil {
			return "", nil, err
		}
		return tomlDoc, liveLayers, nil
	}
	return snapshotLegacyPolicyForFork(parent, snap, haveSnap, now)
}

func snapshotLegacyPolicyForFork(parent *host.Manifest, snap api.PolicySnapshot, haveSnap bool, now time.Time) (string, []api.Layer, error) {
	baseTOML := ""
	if parent.Wall != nil {
		baseTOML = parent.Wall.PolicyTOML
	}
	if !haveSnap {
		return baseTOML, nil, nil
	}
	baseLayers, ok := legacyBaseLayersForFork(parent.Wall)
	if !ok {
		return baseTOML, nil, nil
	}
	liveLayers, err := host.MergeLiveSessionRulesIntoLayers(baseLayers, snap.Rules, now)
	if err != nil {
		return "", nil, err
	}
	tmp := *parent
	tmp.Layers = liveLayers
	tomlDoc, err := host.RebuildPolicyTOML(&tmp)
	if err != nil {
		return "", nil, err
	}
	return tomlDoc, liveLayers, nil
}

func legacyBaseLayersForFork(w *host.WallRecord) ([]api.Layer, bool) {
	var cfg egress.Config
	if w != nil && w.PolicyTOML != "" {
		parsed, err := egress.ParsePolicy([]byte(w.PolicyTOML))
		if err != nil {
			return nil, false
		}
		cfg = parsed
	}
	l := layerFromEgressConfig(cfg)
	if l.Sandbox == nil {
		l.Sandbox = &api.LayerSandbox{}
	}
	if l.Sandbox.Preset == "" && w != nil && w.Preset != "" {
		l.Sandbox.Preset = w.Preset
	}
	if l.Sandbox.Preset == "" {
		l.Sandbox.Preset = api.DefaultSandboxPreset
	}
	if l.Network != nil && l.Network.LAN == nil && w != nil && w.NetworkLAN != nil {
		v := *w.NetworkLAN
		l.Network.LAN = &v
	}
	return []api.Layer{l}, true
}
