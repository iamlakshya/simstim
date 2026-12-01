package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pelletier/go-toml/v2"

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

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	policyTOML, liveLayers, perr := s.snapshotPolicyForFork(ctx, &parentSnap)
	if perr != nil {
		fail("bad_policy", "could not rebuild session policy for fork: "+perr.Error(), "Check the session policy layers before forking.")
		return
	}

	cleanupUnfinished := func() {
		for _, cid := range a.Children {
			_ = os.RemoveAll(paths.SessionDir(cid))
		}
	}

	copyFn := s.opt.ForkCopyFunc
	if copyFn == nil {
		copyFn = host.CopyForkSessionData
	}

	thaw, onProgress, renewStop, renewErr, ferr := s.freezeForFork(ctx, driver)
	if ferr != nil {
		cleanupUnfinished()
		s.audit.Record(AuditEntry{Event: "fork_failed", Session: s.id, Detail: api.CleanText(ferr.Message, maxDetailRunes)})
		fail(ferr.Code, ferr.Message, ferr.Hint)
		return
	}
	defer thaw()

	var copyErr error
	for _, cid := range a.Children {
		if err := copyFn(&parentSnap, cid, onProgress); err != nil {
			copyErr = err
			break
		}
	}
	if renewStop != nil {
		renewStop()
	}
	if copyErr == nil && renewErr != nil {
		copyErr = renewErr()
	}
	thaw()
	if copyErr != nil {
		cleanupUnfinished()
		code := "fork_failed"
		if errors.Is(copyErr, errFreezeRenewFailed) {
			code = "freeze_failed"
		}
		s.audit.Record(AuditEntry{Event: "fork_failed", Session: s.id, Detail: api.CleanText(copyErr.Error(), maxDetailRunes)})
		fail(code, "fork copy failed: "+copyErr.Error(), "Check free disk space and try again.")
		return
	}

	s.audit.Record(AuditEntry{Event: "fork", Session: s.id, Detail: strings.Join(a.Children, ",")})
	res, _ := json.Marshal(host.ForkCopyResponse{Copied: true, PolicyTOML: policyTOML, Layers: liveLayers})
	_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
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
		renewStop, renewErr = s.startFreezeRenewer(ctx, maxMS)
		onProgress = func() error { return renewErr() }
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
	return thaw, nil, nil, nil, nil
}

var errFreezeRenewFailed = errors.New("microvm freeze renewal failed")

// startFreezeRenewer sends ctl "freeze" renewals every max_ms/2 while a microvm
// disk copy is in progress so the guest watchdog never thaws mid-copy. If any
// renewal fails, the error is latched immediately so the copy aborts and
// deletes unfinished copies (isolation spec 6.5).
func (s *Supervisor) startFreezeRenewer(parentCtx context.Context, maxMS int) (stop func(), checkErr func() error) {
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
		if latched == nil {
			latched = err
		}
		mu.Unlock()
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
		if err == nil {
			snap = got
			haveSnap = true
		}
	}
	if len(parent.Layers) > 0 {
		now := time.Now()
		var liveLayers []api.Layer
		if haveSnap {
			liveLayers = host.MergeLiveSessionRulesIntoLayers(parent.Layers, snap.Rules, now)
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
	return snapshotLegacyPolicyTOML(parent.Wall, snap, haveSnap), nil, nil
}

func snapshotLegacyPolicyTOML(w *host.WallRecord, snap api.PolicySnapshot, haveSnap bool) string {
	baseTOML := ""
	if w != nil {
		baseTOML = w.PolicyTOML
	}
	if !haveSnap {
		return baseTOML
	}
	var cfg egress.Config
	if baseTOML != "" {
		parsed, perr := egress.ParsePolicy([]byte(baseTOML))
		if perr != nil {
			return baseTOML
		}
		cfg = parsed
	}
	if cfg.Sandbox.Preset == "" && w != nil && w.Preset != "" {
		cfg.Sandbox.Preset = egress.Preset(w.Preset)
	}
	if cfg.Network.LAN == nil && w != nil && w.NetworkLAN != nil {
		v := *w.NetworkLAN
		cfg.Network.LAN = &v
	}
	changed := false
	for _, r := range snap.Rules {
		if applySessionRuleForFork(&cfg, r) {
			changed = true
		}
	}
	if !changed {
		return baseTOML
	}
	b, err := toml.Marshal(cfg)
	if err != nil {
		return baseTOML
	}
	return string(b)
}

func applySessionRuleForFork(cfg *egress.Config, r api.PolicyRule) bool {
	if r.Layer != "session" || r.Once > 0 {
		return false
	}
	door := r.Door
	if door == "" {
		door = api.DefaultPolicyDoor
	}
	switch {
	case door == string(api.DoorPush) && r.Action == "allow":
		if slices.Contains(cfg.Network.Push, r.Target) {
			return false
		}
		cfg.Network.Push = append(cfg.Network.Push, r.Target)
		return true
	case door == api.DefaultPolicyDoor && len(r.Tools) > 0 && r.Action == "allow":
		if cfg.Network.ModelTools == nil {
			cfg.Network.ModelTools = map[string][]string{}
		}
		added := false
		for _, tool := range r.Tools {
			if !slices.Contains(cfg.Network.ModelTools[r.Target], tool) {
				cfg.Network.ModelTools[r.Target] = append(cfg.Network.ModelTools[r.Target], tool)
				added = true
			}
		}
		return added
	case door == api.DefaultPolicyDoor && r.Action == "allow":
		if slices.Contains(cfg.Network.Allow, r.Target) {
			return false
		}
		cfg.Network.Allow = append(cfg.Network.Allow, r.Target)
		return true
	case door == api.DefaultPolicyDoor && r.Action == "deny":
		if slices.Contains(cfg.Network.Deny, r.Target) {
			return false
		}
		cfg.Network.Deny = append(cfg.Network.Deny, r.Target)
		return true
	default:
		return false
	}
}
