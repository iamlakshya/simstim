package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/wall"
)

// TestStdioNetConnCloseUnblocksOpenReader verifies that closing stdioNetConn
// immediately unblocks a Read on an open pipe (Agy #1 / Codex #8).
func TestStdioNetConnCloseUnblocksOpenReader(t *testing.T) {
	pr, pw := io.Pipe()
	t.Cleanup(func() {
		_ = pw.Close()
		_ = pr.Close()
	})
	var out bytes.Buffer
	conn := newStdioNetConn(bufio.NewReader(pr), &out)

	readErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 16)
		_, err := conn.Read(buf)
		readErr <- err
	}()

	time.Sleep(20 * time.Millisecond)
	if err := conn.Close(); err != nil {
		t.Fatalf("conn.Close: %v", err)
	}
	select {
	case err := <-readErr:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Read after Close = %v, want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stdioNetConn.Read stayed blocked after Close")
	}
	if _, err := conn.Write([]byte("late")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write after Close = %v, want net.ErrClosed", err)
	}
}

type fakeStoppedSFTPSandbox struct {
	guestCloseAfter time.Duration
}

func (f *fakeStoppedSFTPSandbox) Start(ctx context.Context) (net.Conn, error) {
	supConn, guestConn := net.Pipe()
	bgCtx := context.WithoutCancel(ctx)
	go func() {
		sess := link.New(guestConn, link.Guest, link.Options{})
		defer func() { _ = sess.Close() }()
		st, err := sess.Accept(bgCtx)
		if err != nil {
			return
		}
		if f.guestCloseAfter > 0 {
			time.Sleep(f.guestCloseAfter)
		}
		_ = st.Close()
	}()
	return supConn, nil
}
func (*fakeStoppedSFTPSandbox) Stop(context.Context, time.Duration) error { return nil }
func (*fakeStoppedSFTPSandbox) Kill() error                               { return nil }
func (*fakeStoppedSFTPSandbox) Destroy() error                            { return nil }
func (*fakeStoppedSFTPSandbox) Wait() Exit                                { return Exit{} }

// TestServeStoppedSFTPUnblocksWhenGuestClosesWithOpenStdin verifies that
// ServeStoppedSFTP tears down cliLink and returns even if client stdin stays
// open after the guest SFTP stream closes.
func TestServeStoppedSFTPUnblocksWhenGuestClosesWithOpenStdin(t *testing.T) {
	home := testhome.TempDir(t, "stps-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	const id = "stps2345"
	now := time.Now().UTC()
	m := &host.Manifest{
		Schema:    1,
		ID:        id,
		Name:      "stopped-sftp",
		CreatedAt: now,
		Agent:     host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:       home,
		Status:    host.Status{State: host.StateStopped, Since: now},
		Wall: &host.WallRecord{
			Level:  "process",
			Driver: "plain",
		},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(paths.SessionDir(id)) })

	prevFactory := BundleSandboxFactory
	BundleSandboxFactory = func(_ *host.Manifest, _ string) (Sandbox, error) {
		return &fakeStoppedSFTPSandbox{guestCloseAfter: 20 * time.Millisecond}, nil
	}
	t.Cleanup(func() { BundleSandboxFactory = prevFactory })

	// Create a live client bridge link over an io.Pipe whose writer we leave
	// open after the guest closes its SFTP stream.
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	t.Cleanup(func() {
		_ = c2sW.Close()
		_ = c2sR.Close()
		_ = s2cW.Close()
		_ = s2cR.Close()
	})

	// Run a minimal client link peer that accepts the SFTP stream and does NOT
	// close c2sW when done (simulating a half-open / stalled client stdin).
	cliPeerDone := make(chan struct{})
	go func() {
		defer close(cliPeerDone)
		peer := link.New(newStdioNetConn(bufio.NewReader(s2cR), c2sW), link.Guest, link.Options{
			AllowVersionMismatch: true,
			MaxSupervisorStreams: 4,
			MaxGuestStreams:      1,
		})
		defer func() { _ = peer.Close() }()
		st, err := peer.Accept(context.Background())
		if err != nil {
			return
		}
		// Read until guest EOF, then close stream while leaving c2sW open.
		_, _ = io.Copy(io.Discard, st)
		_ = st.Close()
	}()

	done := make(chan bool, 1)
	go func() {
		done <- ServeStoppedSFTP(m, 1, bufio.NewReader(c2sR), s2cW, func(proto.Response) error {
			return nil
		})
	}()

	select {
	case ok := <-done:
		if !ok {
			t.Fatal("ServeStoppedSFTP returned false, want true")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ServeStoppedSFTP hung on cliLink.Close with open stdin")
	}
}

type fakeStoppedBundleSandbox struct {
	runDir string
	done   chan struct{}
}

func (f *fakeStoppedBundleSandbox) Start(context.Context) (net.Conn, error) {
	supConn, guestConn := net.Pipe()
	f.done = make(chan struct{})
	go func() { //nolint:contextcheck // guest.RunConn takes no context
		_ = guest.RunConn(guestConn, f.runDir)
		_ = guestConn.Close()
		close(f.done)
	}()
	return supConn, nil
}
func (*fakeStoppedBundleSandbox) Stop(context.Context, time.Duration) error { return nil }
func (*fakeStoppedBundleSandbox) Kill() error                               { return nil }
func (*fakeStoppedBundleSandbox) Destroy() error                            { return nil }
func (f *fakeStoppedBundleSandbox) Wait() Exit {
	if f.done != nil {
		<-f.done
	}
	return Exit{}
}

// TestPullBundleStoppedChildUsesPrimarySandbox verifies that PullBundle on a
// stopped child session locks, loads, and boots the primary sandbox (SandboxOf)
// and rejects a manifest whose reloaded primary has Wall == nil without
// panicking (Agy #5 / Codex #2).
func TestPullBundleStoppedChildUsesPrimarySandbox(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	home := testhome.TempDir(t, "pchi-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	work := filepath.Join(home, "repo")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), "git", append([]string{"-C", work}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(work, "a.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "a.txt")
	runGit("commit", "-q", "-m", "initial")

	const primaryID = "pchi2345"
	const childID = "cchi2345"
	now := time.Now().UTC()
	primary := &host.Manifest{
		Schema:    1,
		ID:        primaryID,
		Name:      "primary-repo",
		CreatedAt: now,
		Agent:     host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:       work,
		Status:    host.Status{State: host.StateStopped, Since: now},
		Wall: &host.WallRecord{
			Level:          "process",
			Driver:         "plain",
			WorkspaceHost:  work,
			WorkspaceGuest: work,
		},
	}
	childWall := *primary.Wall
	child := &host.Manifest{
		Schema:    1,
		ID:        childID,
		Name:      "child-repo",
		SandboxOf: primaryID,
		CreatedAt: now,
		Agent:     host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:       work,
		Status:    host.Status{State: host.StateStopped, Since: now},
		Wall:      &childWall,
	}
	if err := primary.Save(); err != nil {
		t.Fatal(err)
	}
	if err := child.Save(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(paths.SessionDir(childID))
		_ = os.RemoveAll(paths.SessionDir(primaryID))
	})

	var bootedID string
	prevFactory := BundleSandboxFactory
	BundleSandboxFactory = func(m *host.Manifest, tmpDir string) (Sandbox, error) {
		bootedID = m.ID
		return &fakeStoppedBundleSandbox{runDir: filepath.Join(tmpDir, "guest")}, nil
	}
	t.Cleanup(func() { BundleSandboxFactory = prevFactory })

	var out bytes.Buffer
	if err := PullBundle(child, api.PullBundleArgs{ProbeOnly: true}, &out); err != nil {
		t.Fatalf("PullBundle(stopped child): %v", err)
	}
	if bootedID != primaryID {
		t.Fatalf("stopped bundle sandbox booted manifest ID %q, want primary %q", bootedID, primaryID)
	}
	var hdr api.PullBundleHeader
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &hdr); err != nil {
		t.Fatalf("decode PullBundleHeader: %v (raw=%q)", err, out.String())
	}
	if hdr.Error != nil {
		t.Fatalf("unexpected pull error: %+v", hdr.Error)
	}
	if hdr.Head == "" || hdr.Repo == nil || hdr.Repo.Branch != "main" {
		t.Fatalf("unexpected header: %+v", hdr)
	}
	auditBytes, err := os.ReadFile(paths.AuditLog(primaryID))
	if err != nil || !strings.Contains(string(auditBytes), `"session":"`+childID+`"`) {
		t.Fatalf("primary audit.jsonl missing child session %q: (%q, %v)", childID, auditBytes, err)
	}

	// Reloaded primary with Wall == nil must return structured bad_request instead of panicking.
	primary.Wall = nil
	if err := primary.Save(); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := PullBundle(child, api.PullBundleArgs{ProbeOnly: true}, &out); err != nil {
		t.Fatalf("PullBundle(reloaded Wall==nil): %v", err)
	}
	hdr = api.PullBundleHeader{}
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &hdr); err != nil {
		t.Fatalf("decode error header: %v", err)
	}
	if hdr.Error == nil || hdr.Error.Code != "bad_request" {
		t.Fatalf("reloaded Wall==nil header = %+v, want bad_request", hdr)
	}
}

// TestStoppedWorkspacePathsFallbackWorkspaceGuest verifies that when
// Wall.WorkspaceGuest is empty, stopped bundle sandboxes fall back to
// process.WorkspaceGuestPath(wsHost) matching NewProcessSandbox (Agy #14).
func TestStoppedWorkspacePathsFallbackWorkspaceGuest(t *testing.T) {
	home := testhome.TempDir(t, "wlay-")
	wsHost := filepath.Join(home, "my project")
	m := &host.Manifest{
		ID:  "wlay2345",
		Cwd: wsHost,
		Wall: &host.WallRecord{
			Level:         "process",
			Driver:        "process",
			WorkspaceHost: wsHost,
		},
	}
	gotHost, gotGuest := stoppedWorkspacePaths(m)
	wantGuest := wall.WorkspaceGuestPath(wsHost)
	if gotHost != wsHost || gotGuest != wantGuest {
		t.Fatalf("stoppedWorkspacePaths = (%q, %q), want (%q, %q)", gotHost, gotGuest, wsHost, wantGuest)
	}
}

type stubCloseSandbox struct {
	mu           sync.Mutex
	stopErr      error
	killErr      error
	destroyErr   error
	killCloses   bool
	killCalled   bool
	destroyCalls int
	done         chan struct{}
}

func (*stubCloseSandbox) Start(context.Context) (net.Conn, error) { return nil, errors.New("unused") }
func (s *stubCloseSandbox) Stop(context.Context, time.Duration) error {
	return s.stopErr
}
func (s *stubCloseSandbox) Kill() error {
	s.mu.Lock()
	s.killCalled = true
	if s.killCloses {
		select {
		case <-s.done:
		default:
			close(s.done)
		}
	}
	s.mu.Unlock()
	return s.killErr
}
func (s *stubCloseSandbox) Destroy() error {
	s.mu.Lock()
	s.destroyCalls++
	s.mu.Unlock()
	return s.destroyErr
}
func (s *stubCloseSandbox) Wait() Exit {
	<-s.done
	return Exit{}
}

func TestStoppedSandboxCloseEscalatesKillBoundsWaitAndUnlocks(t *testing.T) {
	origWait := stoppedCloseWaitTimeoutForTest
	origRetry := stoppedCleanupRetryIntervalForTest
	stoppedCloseWaitTimeoutForTest = 60 * time.Millisecond
	stoppedCleanupRetryIntervalForTest = 15 * time.Millisecond
	t.Cleanup(func() {
		stoppedCloseWaitTimeoutForTest = origWait
		stoppedCleanupRetryIntervalForTest = origRetry
	})

	// 1. Stop fails, Kill succeeds and terminates sandbox -> clean close, tmpDir removed, unlocked.
	tmp1 := t.TempDir()
	unlocked1 := false
	sb1 := &stubCloseSandbox{stopErr: errors.New("stop failed"), killCloses: true, done: make(chan struct{})}
	ss1 := &stoppedSandbox{sb: sb1, tmpDir: tmp1, unlock: func() { unlocked1 = true }}
	if err := ss1.close(); err != nil {
		t.Fatalf("ss1.close() = %v, want nil after Kill recovery", err)
	}
	if !sb1.killCalled || sb1.destroyCalls != 1 || !unlocked1 {
		t.Fatalf("ss1 state: kill=%v destroy=%d unlocked=%v", sb1.killCalled, sb1.destroyCalls, unlocked1)
	}
	if _, err := os.Stat(tmp1); !os.IsNotExist(err) {
		t.Fatalf("tmp1 still exists after confirmed stop: err=%v", err)
	}

	// 2. Confirmed exit where Destroy fails -> returns actionable error, unlocks, preserves tmpDir.
	tmpDestroy := t.TempDir()
	unlockedDestroy := false
	sbDestroy := &stubCloseSandbox{killCloses: true, stopErr: errors.New("stop failed"), destroyErr: errors.New("cgroup busy"), done: make(chan struct{})}
	ssDestroy := &stoppedSandbox{sb: sbDestroy, tmpDir: tmpDestroy, unlock: func() { unlockedDestroy = true }}
	if err := ssDestroy.close(); err == nil || !strings.Contains(err.Error(), "cgroup busy") || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("ssDestroy.close() = %v, want destroy error with Try:", err)
	}
	if sbDestroy.destroyCalls != 1 || !unlockedDestroy {
		t.Fatalf("ssDestroy state: destroy=%d unlocked=%v, want 1 and true", sbDestroy.destroyCalls, unlockedDestroy)
	}
	if _, statErr := os.Stat(tmpDestroy); statErr != nil {
		t.Fatalf("tmpDestroy was deleted despite Destroy error: %v", statErr)
	}

	// 3. Stop and Kill fail while Wait stays blocked -> bounded return, Destroy NOT called yet,
	// lock retained and tmpDir preserved until deferred retry owner observes exit.
	tmp2 := t.TempDir()
	var unlockMu sync.Mutex
	unlocked2 := false
	sb2 := &stubCloseSandbox{
		stopErr: errors.New("launcher kill failed"),
		killErr: errors.New("launcher kill failed"),
		done:    make(chan struct{}),
	}
	ss2 := &stoppedSandbox{
		sb:     sb2,
		tmpDir: tmp2,
		unlock: func() {
			unlockMu.Lock()
			unlocked2 = true
			unlockMu.Unlock()
		},
	}
	start := time.Now()
	err := ss2.close()
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("ss2.close() took %s, want bounded wait", elapsed)
	}
	if err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("ss2.close() = %v, want actionable error with Try:", err)
	}
	sb2.mu.Lock()
	killBefore, destroyBefore := sb2.killCalled, sb2.destroyCalls
	sb2.mu.Unlock()
	unlockMu.Lock()
	unlockedBefore := unlocked2
	unlockMu.Unlock()
	if !killBefore || destroyBefore != 0 || unlockedBefore {
		t.Fatalf("ss2 before exit: kill=%v destroy=%d unlocked=%v, want true, 0, false", killBefore, destroyBefore, unlockedBefore)
	}
	if _, statErr := os.Stat(tmp2); statErr != nil {
		t.Fatalf("tmp2 was deleted despite unconfirmed termination: %v", statErr)
	}

	// Once the process eventually exits, the deferred cleanup owner calls Destroy,
	// removes tmp2, and releases the session lock.
	close(sb2.done)
	stoppedCleanups.wg.Wait()
	sb2.mu.Lock()
	destroyAfter := sb2.destroyCalls
	sb2.mu.Unlock()
	unlockMu.Lock()
	unlockedAfter := unlocked2
	unlockMu.Unlock()
	if destroyAfter != 1 || !unlockedAfter {
		t.Fatalf("ss2 after late exit: destroy=%d unlocked=%v, want 1 and true", destroyAfter, unlockedAfter)
	}
	if _, statErr := os.Stat(tmp2); !os.IsNotExist(statErr) {
		t.Fatalf("tmp2 still exists after deferred cleanup succeeded: %v", statErr)
	}

	// 4. bootStoppedSandboxLocked Start failure + Destroy failure preserves tmpDir and surfaces cleanup error.
	home := testhome.TempDir(t, "bootd-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", runDir)
	var createdTmp string
	prevFactory := BundleSandboxFactory
	BundleSandboxFactory = func(_ *host.Manifest, tmpDir string) (Sandbox, error) {
		createdTmp = tmpDir
		return &stubCloseSandbox{destroyErr: errors.New("destroy blew up"), done: make(chan struct{})}, nil
	}
	t.Cleanup(func() { BundleSandboxFactory = prevFactory })
	_, perr := bootStoppedSandboxLocked(&host.Manifest{
		ID:   "boot2345",
		Name: "boot-fail",
		Wall: &host.WallRecord{Level: "process", Driver: "plain"},
	}, "bootfail-", "pull")
	if perr == nil || perr.Code != "sandbox_boot" || !strings.Contains(perr.Message, "destroy blew up") {
		t.Fatalf("bootStoppedSandboxLocked = %+v, want sandbox_boot with destroy error", perr)
	}
	if createdTmp == "" {
		t.Fatal("BundleSandboxFactory was not called")
	}
	if _, statErr := os.Stat(createdTmp); statErr != nil {
		t.Fatalf("createdTmp was removed despite Destroy failure: %v", statErr)
	}
}

func TestStoppedCommonSpecMatchesLiveKeepCacheAndGVisorPIDNS(t *testing.T) {
	home := testhome.TempDir(t, "stspec-")
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))

	const id = "stsp2345"
	rootfs := filepath.Join(home, "rootfs")
	work := filepath.Join(home, "work")
	if err := os.MkdirAll(rootfs, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(paths.SessionStateDir(id), ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}

	m := &host.Manifest{
		ID:  id,
		Cwd: work,
		Wall: &host.WallRecord{
			Level:         api.LevelProcess,
			Driver:        "process",
			WorkspaceHost: work,
			StateDirs:     []string{".claude", ".missing"},
			CacheDirs:     []string{".cache/go-build"},
			Keep:          []string{".bash_history"},
			ShareNet:      true,
		},
	}
	common := assembleWallCommonSpec(id, rootfs, m)
	// Exercise buildStoppedWallCommonSpec's override logic via assembleStoppedWallCommonSpec.
	applyStoppedCommonOverrides(&common, m)
	if common.shareNet {
		t.Fatal("stopped common spec kept ShareNet=true")
	}
	if !slices.Equal(common.stateDirs, []string{".claude"}) {
		t.Fatalf("stateDirs = %v, want [.claude]", common.stateDirs)
	}
	if !slices.Equal(common.cacheDirs, []string{".cache/go-build"}) {
		t.Fatalf("cacheDirs = %v, want [.cache/go-build]", common.cacheDirs)
	}
	if common.keepHost == "" || !slices.Equal(common.keepFiles, []string{".bash_history"}) {
		t.Fatalf("keep = (%q, %v), want non-empty keepHost and [.bash_history]", common.keepHost, common.keepFiles)
	}
	ps := processSpecFromCommon(id, "/bin/helper", common)
	if ps.ShareNet || ps.KeepHost != common.keepHost || !slices.Equal(ps.KeepFiles, []string{".bash_history"}) || !slices.Equal(ps.CacheDirs, []string{".cache/go-build"}) {
		t.Fatalf("processSpecFromCommon = %+v", ps)
	}
	gs := gvisorSpecFromCommon(id, "/bin/helper", common)
	gs.SessionDir = "/tmp/stopped-gv"
	if gs.SessionDir != "/tmp/stopped-gv" || gs.KeepHost != common.keepHost || !slices.Contains(gs.ExtraEnv, brand.Env("GUEST_ISOLATED_PIDNS")+"=1") {
		t.Fatalf("gvisorSpecFromCommon = %+v", gs)
	}
}

type wedgedPullBundleSandbox struct {
	stubCloseSandbox
}

func (s *wedgedPullBundleSandbox) Start(context.Context) (net.Conn, error) {
	supConn, guestConn := net.Pipe()
	go func() {
		// Close guest side immediately after accept/EOF so PullBundle finishes
		// its stream and enters ss.Close() while Wait() stays blocked on s.done.
		_ = guestConn.Close()
	}()
	return supConn, nil
}

func TestPullBundleUnconfirmedStopRetainsSessionLockUntilDeferredCleanupExits(t *testing.T) {
	origWait := stoppedCloseWaitTimeoutForTest
	origRetry := stoppedCleanupRetryIntervalForTest
	stoppedCloseWaitTimeoutForTest = 40 * time.Millisecond
	stoppedCleanupRetryIntervalForTest = 10 * time.Millisecond
	t.Cleanup(func() {
		stoppedCloseWaitTimeoutForTest = origWait
		stoppedCleanupRetryIntervalForTest = origRetry
	})

	home := testhome.TempDir(t, "pllk-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	const id = "pllk2345"
	now := time.Now().UTC()
	m := &host.Manifest{
		Schema:    1,
		ID:        id,
		Name:      "pull-lock-handoff",
		CreatedAt: now,
		Agent:     host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:       home,
		Status:    host.Status{State: host.StateStopped, Since: now},
		Wall:      &host.WallRecord{Level: "process", Driver: "plain", WorkspaceHost: home, WorkspaceGuest: home},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(paths.SessionDir(id)) })

	sb := &wedgedPullBundleSandbox{
		stubCloseSandbox: stubCloseSandbox{
			stopErr: errors.New("stop failed"),
			killErr: errors.New("still alive"),
			done:    make(chan struct{}),
		},
	}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(sb.done) }) }
	t.Cleanup(func() {
		release()
		stoppedCleanups.wg.Wait()
	})

	var createdTmp string
	prevFactory := BundleSandboxFactory
	BundleSandboxFactory = func(_ *host.Manifest, tmpDir string) (Sandbox, error) {
		createdTmp = tmpDir
		return sb, nil
	}
	t.Cleanup(func() { BundleSandboxFactory = prevFactory })

	var out bytes.Buffer
	_ = PullBundle(m, api.PullBundleArgs{ProbeOnly: true}, &out)

	// While Wait() has not confirmed exit, the session lock MUST still be held
	// by the deferred cleanup owner, Destroy must not have run, and tmpDir must stay.
	if unlock, err := host.LockSessionWait(id, 30*time.Millisecond); err == nil {
		unlock()
		t.Fatal("PullBundle released session lock before deferred cleanup confirmed sandbox exit")
	}
	sb.mu.Lock()
	destroyBefore := sb.destroyCalls
	sb.mu.Unlock()
	if destroyBefore != 0 {
		t.Fatalf("destroyCalls before late exit = %d, want 0", destroyBefore)
	}
	if createdTmp == "" {
		t.Fatal("BundleSandboxFactory was not called")
	}
	if _, statErr := os.Stat(createdTmp); statErr != nil {
		t.Fatalf("tmpDir removed before late exit: %v", statErr)
	}

	// Release Wait(): deferred cleanup must Destroy, remove tmpDir, and release lock.
	release()
	stoppedCleanups.wg.Wait()
	sb.mu.Lock()
	destroyAfter := sb.destroyCalls
	sb.mu.Unlock()
	if destroyAfter != 1 {
		t.Fatalf("destroyCalls after late exit = %d, want 1", destroyAfter)
	}
	if _, statErr := os.Stat(createdTmp); !os.IsNotExist(statErr) {
		t.Fatalf("tmpDir still exists after deferred cleanup succeeded: %v", statErr)
	}
	unlock, err := host.LockSessionWait(id, time.Second)
	if err != nil {
		t.Fatalf("session lock not released after deferred cleanup joined: %v", err)
	}
	unlock()
}
