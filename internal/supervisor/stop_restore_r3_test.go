package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

type failingRestoreSandbox struct {
	startErr     error
	killErr      error
	destroyErr   error
	killCalls    atomic.Int32
	destroyCalls atomic.Int32
}

func (f *failingRestoreSandbox) Start(context.Context) (net.Conn, error) { return nil, f.startErr }
func (f *failingRestoreSandbox) Stop(context.Context, time.Duration) error {
	return nil
}

func (f *failingRestoreSandbox) Kill() error {
	f.killCalls.Add(1)
	return f.killErr
}

func (f *failingRestoreSandbox) Wait() Exit { return Exit{Code: 1} }

func (f *failingRestoreSandbox) Destroy() error {
	f.destroyCalls.Add(1)
	return f.destroyErr
}

type failingDestroyStopSandbox struct {
	wedgedStopSandbox
	killErr    error
	destroyErr error
}

func (f *failingDestroyStopSandbox) Kill() error {
	f.killCalls.Add(1)
	return f.killErr
}

func (f *failingDestroyStopSandbox) Destroy() error {
	f.destroyCalls.Add(1)
	return f.destroyErr
}

func TestFinishSandboxExitSetsStoppingAndFinalizesEvenWhenStoppingSet(t *testing.T) {
	sb := &failingDestroyStopSandbox{
		wedgedStopSandbox: wedgedStopSandbox{done: make(chan struct{})},
		destroyErr:        errors.New("destroy slot boom"),
	}
	close(sb.done)
	const id = "fse12345"
	sup := newMinimalStopSupervisor(t, id, sb)

	// Simulate prepareMemorySnapshot having set s.stopping=true before sbExit
	// won waitEnd (Agy #1).
	sup.mu.Lock()
	sup.stopping = true
	sup.mu.Unlock()

	err := sup.finishSandboxExit(Exit{Code: 2})
	if err == nil || !strings.Contains(err.Error(), "destroy slot boom") {
		t.Fatalf("finishSandboxExit err = %v, want propagated destroy error", err)
	}
	if !sup.ended || !sup.stopping {
		t.Fatalf("expected ended=true stopping=true, got ended=%v stopping=%v", sup.ended, sup.stopping)
	}
	reloaded, lerr := host.LoadManifest(id)
	if lerr != nil {
		t.Fatal(lerr)
	}
	if reloaded.Status.State != host.StateErrored {
		t.Fatalf("reloaded status = %+v, want StateErrored (not StateWorking)", reloaded.Status)
	}

	// Verify waitEnd drains a pre-queued stopCh ahead of sbExit.
	sb2 := &wedgedStopSandbox{done: make(chan struct{})}
	close(sb2.done)
	const id2 = "fse22345"
	sup2 := newMinimalStopSupervisor(t, id2, sb2)
	sup2.stopCh = make(chan stopRequest, 1)
	sup2.stopCh <- stopRequest{kind: stopKindStop, reason: "user stop"}
	sbExit := make(chan Exit, 1)
	sbExit <- Exit{Code: 9}
	sig := make(chan os.Signal, 1)

	if err := sup2.waitEnd(sig, sbExit); err != nil {
		t.Fatalf("waitEnd: %v", err)
	}
	got2, err := host.LoadManifest(id2)
	if err != nil {
		t.Fatal(err)
	}
	if got2.Status.State != host.StateStopped || got2.Status.Reason != "user stop" {
		t.Fatalf("waitEnd picked sbExit over queued stopCh: status=%+v", got2.Status)
	}
}

func TestUnconfirmedStopPreservesRuntimeOwnershipAndPropagatesDestroyError(t *testing.T) {
	sb := &failingDestroyStopSandbox{
		wedgedStopSandbox: wedgedStopSandbox{
			stopErr: errors.New("stop rpc failed"),
			done:    make(chan struct{}),
		},
		killErr:    errors.New("launcher kill failed"),
		destroyErr: errors.New("destroy_slot_failed"),
	}
	t.Cleanup(func() { close(sb.done) })

	const id = "unc22345"
	const childID = "unc32345"
	sup := newMinimalStopSupervisor(t, id, sb)
	sup.m.Run = host.Runtime{HolderPID: 4242, AgentPID: 4343, Unit: "session-unc.service"}
	if err := sup.m.Save(); err != nil {
		t.Fatal(err)
	}

	sock := paths.Socket(id)
	if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := host.ListenPrivate(sock, "test primary socket")
	if err != nil {
		t.Fatal(err)
	}
	sup.ln = ln
	t.Cleanup(func() { _ = os.Remove(sock) })

	childM := &host.Manifest{
		Schema:    1,
		ID:        childID,
		SandboxOf: id,
		Name:      "child",
		Agent:     host.AgentInfo{Kind: "shell"},
		Run:       host.Runtime{HolderPID: 4242, AgentPID: 4444, Unit: "session-unc.service"},
		Status:    host.Status{State: host.StateWorking, Since: time.Now().UTC()},
	}
	if err := childM.Save(); err != nil {
		t.Fatal(err)
	}
	sup.sessions[childID] = &sandboxSession{id: childID, m: childM}

	sbExit := make(chan Exit, 1)
	err = sup.finishStopReq(stopRequest{kind: stopKindStop, reason: "stop"}, sbExit)
	if err == nil {
		t.Fatal("expected error on unconfirmed stop")
	}
	for _, want := range []string{"stop rpc failed", "launcher kill failed", "did not confirm exit"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, missing %q", err, want)
		}
	}
	if sb.destroyCalls.Load() != 0 {
		t.Fatalf("destroyCalls = %d, want 0 when stop exit is unconfirmed", sb.destroyCalls.Load())
	}

	gotPrimary, err := host.LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	if gotPrimary.Status.State != host.StateErrored {
		t.Fatalf("primary state = %q, want errored (not stopped)", gotPrimary.Status.State)
	}
	if gotPrimary.Run.HolderPID != 4242 || gotPrimary.Run.AgentPID != 4343 || gotPrimary.Run.Unit != "session-unc.service" || !gotPrimary.Run.StopUnconfirmed {
		t.Fatalf("primary Run ownership on unconfirmed stop: %+v, want StopUnconfirmed=true", gotPrimary.Run)
	}
	gotChild, err := host.LoadManifest(childID)
	if err != nil {
		t.Fatal(err)
	}
	if gotChild.Status.State != host.StateErrored || gotChild.Run.HolderPID != 4242 || gotChild.Run.Unit != "session-unc.service" || !gotChild.Run.StopUnconfirmed {
		t.Fatalf("child state/Run on unconfirmed stop = (%q, %+v), want StopUnconfirmed=true", gotChild.Status.State, gotChild.Run)
	}
	if _, err := os.Stat(sock); err != nil {
		t.Fatalf("primary socket was removed despite unconfirmed stop: %v", err)
	}

	// Stopped-disk access paths (stopped SFTP and stopped pull) must refuse while
	// StopUnconfirmed is set, even though the preserved socket is no longer accepting.
	origFactory := BundleSandboxFactory
	BundleSandboxFactory = func(*host.Manifest, string) (Sandbox, error) {
		t.Fatal("BundleSandboxFactory must not boot a temporary sandbox while stop is unconfirmed")
		return nil, errors.New("unexpected boot")
	}
	t.Cleanup(func() { BundleSandboxFactory = origFactory })

	if _, perr := bootStoppedSandboxLocked(gotPrimary, "unc-", "open SFTP on"); perr == nil || perr.Code != "stop_failed" {
		t.Fatalf("bootStoppedSandboxLocked after unconfirmed stop = %+v, want stop_failed", perr)
	}
	var sftpResp proto.Response
	ServeStoppedSFTP(gotPrimary, 7, bufio.NewReader(strings.NewReader("")), io.Discard, func(resp proto.Response) error {
		sftpResp = resp
		return nil
	})
	if sftpResp.OK || sftpResp.Error == nil || sftpResp.Error.Code != "stop_failed" {
		t.Fatalf("ServeStoppedSFTP(primary) after unconfirmed stop = %+v, want stop_failed", sftpResp)
	}
	sftpResp = proto.Response{}
	ServeStoppedSFTP(gotChild, 8, bufio.NewReader(strings.NewReader("")), io.Discard, func(resp proto.Response) error {
		sftpResp = resp
		return nil
	})
	if sftpResp.OK || sftpResp.Error == nil || sftpResp.Error.Code != "stop_failed" {
		t.Fatalf("ServeStoppedSFTP(child) after unconfirmed stop = %+v, want stop_failed", sftpResp)
	}
	var pullBuf bytes.Buffer
	_ = PullBundle(gotPrimary, api.PullBundleArgs{}, &pullBuf)
	if !strings.Contains(pullBuf.String(), "stop_failed") {
		t.Fatalf("PullBundle after unconfirmed stop output = %q, want stop_failed", pullBuf.String())
	}

	// Confirmed stop still calls Destroy and propagates destroy errors.
	sbConfirmed := &failingDestroyStopSandbox{
		wedgedStopSandbox: wedgedStopSandbox{done: make(chan struct{})},
		destroyErr:        errors.New("destroy_slot_failed"),
	}
	close(sbConfirmed.done)
	const confirmedID = "cnf12345"
	supConfirmed := newMinimalStopSupervisor(t, confirmedID, sbConfirmed)
	confirmedExit := make(chan Exit, 1)
	confirmedExit <- Exit{Code: 0}
	if err := supConfirmed.finishStopReq(stopRequest{kind: stopKindStop, reason: "stop"}, confirmedExit); err == nil || !strings.Contains(err.Error(), "destroy_slot_failed") {
		t.Fatalf("confirmed stop with destroy failure err = %v, want destroy_slot_failed", err)
	}
	if sbConfirmed.destroyCalls.Load() != 1 {
		t.Fatalf("confirmed stop destroyCalls = %d, want 1", sbConfirmed.destroyCalls.Load())
	}
}

func TestFailedMemoryRestoreRequiresConfirmedKillAndDestroyBeforeColdBoot(t *testing.T) {
	runCase := func(t *testing.T, id string, killErr, destroyErr error, wantCold, wantDestroy, wantSnapRemoved bool) {
		t.Helper()
		sb := &failingRestoreSandbox{
			startErr:   errors.New("restore vmm failed"),
			killErr:    killErr,
			destroyErr: destroyErr,
		}
		sup := newMinimalStopSupervisor(t, id, sb)
		snapDir := paths.MemorySnapshotDir(id)
		if err := os.MkdirAll(snapDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(snapDir, "mem.bin"), []byte("snap"), 0o600); err != nil {
			t.Fatal(err)
		}
		coldCalled := false
		sup.opt.ColdSandbox = func() (Sandbox, error) {
			coldCalled = true
			return &failingRestoreSandbox{}, nil
		}

		restored, err := sup.tryRestoreMemoryBeforeColdBoot(200*time.Millisecond, []string{"K=v"})
		if restored {
			t.Fatal("restored = true, want false")
		}
		if coldCalled != wantCold {
			t.Fatalf("coldCalled = %v, want %v (err=%v)", coldCalled, wantCold, err)
		}
		if (sb.destroyCalls.Load() > 0) != wantDestroy {
			t.Fatalf("destroyCalls = %d, wantDestroy = %v", sb.destroyCalls.Load(), wantDestroy)
		}
		_, statErr := os.Stat(snapDir)
		snapRemoved := errors.Is(statErr, os.ErrNotExist)
		if snapRemoved != wantSnapRemoved {
			t.Fatalf("snapRemoved = %v, want %v (statErr=%v)", snapRemoved, wantSnapRemoved, statErr)
		}
		if !wantCold && err == nil {
			t.Fatal("expected cleanup error when cold boot is blocked")
		}
		if wantCold && err != nil {
			t.Fatalf("unexpected error when cleanup succeeded: %v", err)
		}
	}

	t.Run("kill unconfirmed blocks destroy snapshot removal and cold boot", func(t *testing.T) {
		runCase(t, "mrk12345", errors.New("VMM did not exit within 5s"), nil, false, false, false)
	})
	t.Run("destroy failure blocks snapshot removal and cold boot", func(t *testing.T) {
		runCase(t, "mrk22345", nil, errors.New("destroy slot failed"), false, true, false)
	})
	t.Run("confirmed kill and destroy allows cold boot fallback", func(t *testing.T) {
		runCase(t, "mrk32345", nil, nil, true, true, true)
	})
	t.Run("RunWith preserves restore safeguard and gates destroy on kill confirmation", func(t *testing.T) {
		home := testhome.TempDir(t, "mrk4-")
		runDir := filepath.Join(home, "run")
		if err := os.MkdirAll(runDir, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOME", home)
		t.Setenv("XDG_RUNTIME_DIR", runDir)

		const id = "mrk42345"
		now := time.Now().UTC()
		m := &host.Manifest{
			Schema:    1,
			ID:        id,
			Name:      "restore-runwith",
			CreatedAt: now,
			Agent:     host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			Cwd:       home,
			Status:    host.Status{State: host.StateStarting, Since: now},
			Wall:      &host.WallRecord{Level: "none", Driver: "none", MemoryKept: true},
		}
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}
		snapDir := paths.MemorySnapshotDir(id)
		if err := os.MkdirAll(snapDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(snapDir, "mem.bin"), []byte("snap"), 0o600); err != nil {
			t.Fatal(err)
		}
		sb := &failingRestoreSandbox{
			startErr: errors.New("restore vmm failed"),
			killErr:  errors.New("VMM did not exit within 5s"),
		}
		err := runTestSupervisor(id, sb, Options{
			RestoreMemory: true,
			ColdSandbox: func() (Sandbox, error) {
				t.Fatal("ColdSandbox must not be called when restore Kill fails")
				return nil, nil
			},
			BootTimeout: 200 * time.Millisecond,
		})
		if err == nil || !strings.Contains(err.Error(), "VMM did not exit") {
			t.Fatalf("RunWith err = %v, want kill confirmation error", err)
		}
		if sb.killCalls.Load() != 1 {
			t.Fatalf("RunWith killCalls = %d, want 1 (no outer retry)", sb.killCalls.Load())
		}
		if sb.destroyCalls.Load() != 0 {
			t.Fatalf("RunWith destroyCalls = %d, want 0 when kill is unconfirmed", sb.destroyCalls.Load())
		}
		if _, statErr := os.Stat(snapDir); statErr != nil {
			t.Fatalf("memory snapshot removed despite unconfirmed kill: %v", statErr)
		}
		gotM, lerr := host.LoadManifest(id)
		if lerr != nil || !gotM.Run.StopUnconfirmed {
			t.Fatalf("manifest after unconfirmed restore boot failure = (%+v, %v), want StopUnconfirmed=true", gotM, lerr)
		}
	})
	t.Run("RunWith gates cold boot destroy on kill confirmation", func(t *testing.T) {
		home := testhome.TempDir(t, "mrk5-")
		runDir := filepath.Join(home, "run")
		if err := os.MkdirAll(runDir, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOME", home)
		t.Setenv("XDG_RUNTIME_DIR", runDir)

		const id = "mrk52345"
		now := time.Now().UTC()
		m := &host.Manifest{
			Schema:    1,
			ID:        id,
			Name:      "cold-runwith",
			CreatedAt: now,
			Agent:     host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			Cwd:       home,
			Status:    host.Status{State: host.StateStarting, Since: now},
			Wall:      &host.WallRecord{Level: "none", Driver: "none"},
		}
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}
		sb := &failingRestoreSandbox{
			startErr: errors.New("vmm start failed"),
			killErr:  errors.New("vmm kill failed"),
		}
		err := runTestSupervisor(id, sb, Options{BootTimeout: 200 * time.Millisecond})
		if err == nil {
			t.Fatal("RunWith succeeded despite startErr")
		}
		if sb.killCalls.Load() != 1 {
			t.Fatalf("RunWith cold boot killCalls = %d, want 1", sb.killCalls.Load())
		}
		if sb.destroyCalls.Load() != 0 {
			t.Fatalf("RunWith cold boot destroyCalls = %d, want 0 when kill fails", sb.destroyCalls.Load())
		}
	})
}

func TestResumedChildrenRejectMismatchedIDPreserveLiveSocketDeferAcceptAndEnforceLimit(t *testing.T) {
	sb := &failingRestoreSandbox{}
	const primaryID = "rcm12345"
	sup := newMinimalStopSupervisor(t, primaryID, sb)
	t.Cleanup(func() { sup.closeChildSockets() })

	// 1. Corrupt manifest whose cm.ID != h.Session must be rejected.
	const badFileID = "bad22345"
	const otherID = "oth22345"
	badM := &host.Manifest{Schema: 1, ID: otherID, SandboxOf: primaryID, Name: "bad", Agent: host.AgentInfo{Kind: "shell"}}
	if err := os.MkdirAll(paths.SessionDir(badFileID), 0o700); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(badM)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Manifest(badFileID), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if child := sup.prepareResumedChild(guest.ResumedHolder{Session: badFileID, Alive: true}, "u", time.Now().UTC()); child != nil {
		t.Fatalf("prepareResumedChild accepted mismatched cm.ID=%q for h.Session=%q", child.id, badFileID)
	}

	// 2. Existing live child socket must not be unlinked by prepareResumedChild.
	const liveChildID = "liv22345"
	liveM := &host.Manifest{Schema: 1, ID: liveChildID, SandboxOf: primaryID, Name: "live", Agent: host.AgentInfo{Kind: "shell"}}
	if err := liveM.Save(); err != nil {
		t.Fatal(err)
	}
	liveSock := paths.Socket(liveChildID)
	if err := os.MkdirAll(filepath.Dir(liveSock), 0o700); err != nil {
		t.Fatal(err)
	}
	liveLn, err := host.ListenPrivate(liveSock, "live child socket")
	if err != nil {
		t.Fatal(err)
	}
	sup.sessions[liveChildID] = &sandboxSession{id: liveChildID, m: liveM, ln: liveLn}
	if child := sup.prepareResumedChild(guest.ResumedHolder{Session: liveChildID, Alive: true}, "u", time.Now().UTC()); child != nil {
		t.Fatal("prepareResumedChild reopened already-registered child session")
	}
	if _, err := os.Stat(liveSock); err != nil {
		t.Fatalf("live child socket was removed: %v", err)
	}

	// 3. finishMemoryResume defers starting acceptChildLoop until startResumedChildLoops (Agy #4).
	const goodChildID = "gud22345"
	goodM := &host.Manifest{Schema: 1, ID: goodChildID, SandboxOf: primaryID, Name: "good", Agent: host.AgentInfo{Kind: "shell"}}
	if err := goodM.Save(); err != nil {
		t.Fatal(err)
	}
	holders := []guest.ResumedHolder{
		{Session: primaryID, AgentPID: 11, Cols: 80, Rows: 24, Alive: true, State: api.StateIdle, Source: "hooks"},
		{Session: goodChildID, AgentPID: 22, Cols: 80, Rows: 24, Alive: true, State: api.StateWorking, Source: "hooks"},
	}
	sup.finishMemoryResume(holders[0], holders)
	goodSess := sup.sessions[goodChildID]
	if goodSess == nil {
		t.Fatalf("good child %s not registered by finishMemoryResume", goodChildID)
	}
	if goodSess.acceptDone != nil {
		t.Fatal("finishMemoryResume started acceptChildLoop before startResumedChildLoops")
	}
	sup.startResumedChildLoops()
	if goodSess.acceptDone == nil {
		t.Fatal("startResumedChildLoops did not start acceptChildLoop")
	}

	// 4. reservePendingChild enforces shared maxSandboxChildren cap (Codex #5).
	const capPrimary = "cap12345"
	supCap := newMinimalStopSupervisor(t, capPrimary, sb)
	for i := range maxSandboxChildren {
		cid := fmt.Sprintf("ch%06d", i)
		cm := host.Manifest{ID: cid, Name: cid, SandboxOf: capPrimary, Agent: host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}}}
		if _, _, _, _, perr := supCap.reservePendingChild(&cm); perr != nil {
			t.Fatalf("reservePendingChild #%d failed unexpectedly: %+v", i, perr)
		}
	}
	over := host.Manifest{ID: "ch999999", Name: "over", SandboxOf: capPrimary, Agent: host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}}}
	if _, _, _, _, perr := supCap.reservePendingChild(&over); perr == nil || perr.Code != "child_limit" {
		t.Fatalf("reservePendingChild #%d = %+v, want child_limit error", maxSandboxChildren+1, perr)
	}
}

func TestBootSandboxClearsSecretEnvOnEarlyStartError(t *testing.T) {
	sb := &failingRestoreSandbox{startErr: errors.New("start failed")}
	const id = "bse12345"
	sup := newMinimalStopSupervisor(t, id, sb)
	secretEnv := []string{"API_KEY=super-secret-value"}
	if err := sup.bootSandbox(secretEnv, nil, false); err == nil {
		t.Fatal("expected bootSandbox error")
	}
	if secretEnv[0] != "" {
		t.Fatalf("bootSandbox left secretEnv uncleared on early error: %q", secretEnv[0])
	}
}
