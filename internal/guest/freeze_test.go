package guest

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
)

func ctlCallTest(t *testing.T, ctl *link.Stream, id uint64, op string, args any) proto.Response {
	t.Helper()
	w := proto.NewWriter(ctl)
	req := proto.Request{ID: id, Op: op}
	if args != nil {
		b, err := json.Marshal(args)
		if err != nil {
			t.Fatalf("marshal %s: %v", op, err)
		}
		req.Args = b
	}
	if err := w.WriteJSON(proto.TRequest, req); err != nil {
		t.Fatalf("write ctl %s: %v", op, err)
	}
	r := bufio.NewReader(ctl)
	for {
		_ = ctl.SetReadDeadline(time.Now().Add(5 * time.Second))
		f, err := proto.Read(r)
		if err != nil {
			t.Fatalf("read ctl reply for %s: %v", op, err)
		}
		if f.Type != proto.TResponse {
			continue
		}
		var resp proto.Response
		if err := json.Unmarshal(f.Payload, &resp); err != nil {
			t.Fatalf("unmarshal ctl reply: %v", err)
		}
		if resp.ID == id {
			return resp
		}
	}
}

func startFreezeTestRunner(t *testing.T, opts RunOptions) (*link.Stream, func()) {
	t.Helper()
	supConn, guestConn := net.Pipe()
	runDir := t.TempDir()
	done := make(chan error, 1)
	go func() {
		done <- RunConnWithOptions(guestConn, runDir, opts)
	}()
	sess := link.New(supConn, link.Supervisor, link.Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctl, err := sess.Open(ctx, link.KindCtl, nil)
	if err != nil {
		_ = sess.Close()
		t.Fatalf("open ctl: %v", err)
	}
	cleanup := func() {
		_ = ctl.Close()
		_ = sess.Close()
		_ = supConn.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("guest runner did not exit")
		}
	}
	return ctl, cleanup
}

func TestGuestFreezeAutoThaw(t *testing.T) {
	var freezes, thaws atomic.Int32
	thawedCh := make(chan struct{}, 2)

	ctl, cleanup := startFreezeTestRunner(t, RunOptions{
		SessionMount: "/fake/session",
		FreezeFS: func(path string) (any, error) {
			if path != "/fake/session" {
				t.Errorf("freeze path = %q, want /fake/session", path)
			}
			freezes.Add(1)
			return "handle-1", nil
		},
		ThawFS: func(handle any) error {
			if handle != "handle-1" {
				t.Errorf("thaw handle = %v, want handle-1", handle)
			}
			thaws.Add(1)
			thawedCh <- struct{}{}
			return nil
		},
	})
	defer cleanup()

	resp := ctlCallTest(t, ctl, 1, "freeze", FreezeReq{MaxMS: 60})
	if !resp.OK {
		t.Fatalf("freeze failed: %+v", resp.Error)
	}
	var fr FreezeResp
	if err := json.Unmarshal(resp.Result, &fr); err != nil {
		t.Fatalf("decode freeze resp: %v", err)
	}
	if !fr.Frozen || fr.Renewed || fr.MaxMS != 60 {
		t.Fatalf("unexpected freeze resp: %+v", fr)
	}
	if freezes.Load() != 1 {
		t.Fatalf("freezes = %d, want 1", freezes.Load())
	}

	select {
	case <-thawedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("auto-thaw watchdog did not fire after max_ms")
	}
	if thaws.Load() != 1 {
		t.Fatalf("thaws = %d, want 1", thaws.Load())
	}

	// Idempotent thaw after auto-thaw succeeds without calling ThawFS again.
	tResp := ctlCallTest(t, ctl, 2, "thaw", map[string]any{})
	if !tResp.OK {
		t.Fatalf("idempotent thaw failed: %+v", tResp.Error)
	}
	if thaws.Load() != 1 {
		t.Fatalf("thaws after idempotent thaw = %d, want 1", thaws.Load())
	}
}

func TestGuestFreezeRenewalExtendsWatchdog(t *testing.T) {
	var freezes, thaws atomic.Int32
	var mu sync.Mutex
	var events []string
	record := func(e string) {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
	}

	ctl, cleanup := startFreezeTestRunner(t, RunOptions{
		SessionMount: "/fake/session",
		FreezeFS: func(string) (any, error) {
			freezes.Add(1)
			record("freeze")
			return "h", nil
		},
		ThawFS: func(any) error {
			thaws.Add(1)
			record("thaw")
			return nil
		},
	})
	defer cleanup()

	r1 := ctlCallTest(t, ctl, 1, "freeze", FreezeReq{MaxMS: 120})
	if !r1.OK {
		t.Fatalf("initial freeze failed: %+v", r1.Error)
	}
	time.Sleep(70 * time.Millisecond)

	// Renew before 120ms expires: must reset timer without thawing or re-freezing.
	r2 := ctlCallTest(t, ctl, 2, "freeze", FreezeReq{MaxMS: 200, Renew: true})
	if !r2.OK {
		t.Fatalf("renew freeze failed: %+v", r2.Error)
	}
	var fr FreezeResp
	if err := json.Unmarshal(r2.Result, &fr); err != nil {
		t.Fatalf("decode renew resp: %v", err)
	}
	if !fr.Frozen || !fr.Renewed || fr.MaxMS != 200 {
		t.Fatalf("renew resp = %+v, want frozen=true renewed=true max_ms=200", fr)
	}

	// Sleep past original 120ms deadline (now ~160ms since initial freeze, 90ms since renewal).
	time.Sleep(90 * time.Millisecond)
	if thaws.Load() != 0 {
		t.Fatalf("unexpected early thaw during renewal window: thaws=%d", thaws.Load())
	}
	if freezes.Load() != 1 {
		t.Fatalf("freezes = %d, want 1 (renewal must not re-run FIFREEZE)", freezes.Load())
	}

	// Explicit thaw now releases cleanly and cancels the watchdog timer.
	r3 := ctlCallTest(t, ctl, 3, "thaw", map[string]any{})
	if !r3.OK {
		t.Fatalf("explicit thaw failed: %+v", r3.Error)
	}
	time.Sleep(250 * time.Millisecond)
	if thaws.Load() != 1 {
		t.Fatalf("thaws = %d, want 1", thaws.Load())
	}
	mu.Lock()
	gotEvents := append([]string(nil), events...)
	mu.Unlock()
	if strings.Join(gotEvents, ",") != "freeze,thaw" {
		t.Fatalf("events = %v, want [freeze thaw]", gotEvents)
	}
}

func TestGuestFreezeWithoutMountFails(t *testing.T) {
	ctl, cleanup := startFreezeTestRunner(t, RunOptions{})
	defer cleanup()

	resp := ctlCallTest(t, ctl, 1, "freeze", FreezeReq{MaxMS: 500})
	if resp.OK || resp.Error == nil || resp.Error.Code != "freeze_failed" {
		t.Fatalf("freeze without SessionMount = %+v, want freeze_failed", resp)
	}
}

func TestGuestFreezeRenewalAfterAutoThawFailsWithoutRefreezing(t *testing.T) {
	var freezes, thaws atomic.Int32
	thawedCh := make(chan struct{}, 2)

	ctl, cleanup := startFreezeTestRunner(t, RunOptions{
		SessionMount: "/fake/session",
		FreezeFS: func(string) (any, error) {
			freezes.Add(1)
			return "h", nil
		},
		ThawFS: func(any) error {
			thaws.Add(1)
			thawedCh <- struct{}{}
			return nil
		},
	})
	defer cleanup()

	r1 := ctlCallTest(t, ctl, 1, "freeze", FreezeReq{MaxMS: 50})
	if !r1.OK {
		t.Fatalf("initial freeze failed: %+v", r1.Error)
	}
	select {
	case <-thawedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("auto-thaw did not fire")
	}

	// Late renewal must fail with freeze_failed without calling FreezeFS again.
	r2 := ctlCallTest(t, ctl, 2, "freeze", FreezeReq{MaxMS: 200, Renew: true})
	if r2.OK || r2.Error == nil || r2.Error.Code != "freeze_failed" {
		t.Fatalf("late renewal = %+v, want freeze_failed", r2)
	}
	if freezes.Load() != 1 {
		t.Fatalf("freezes = %d, want 1 (must not silently re-freeze)", freezes.Load())
	}
	if thaws.Load() != 1 {
		t.Fatalf("thaws = %d, want 1", thaws.Load())
	}
}

func TestGuestRenameForkBranches(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	runGit := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.invalid",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.invalid",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	workDir := t.TempDir()
	parentID := "abcd2345"
	childID := "efgh6723"
	parentMain := brand.Name + "/" + parentID + "/work"
	parentExtra := brand.Name + "/" + parentID + "/side"

	// Create main repo directly in workDir.
	runGit(workDir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(workDir, "a.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(workDir, "add", "a.txt")
	runGit(workDir, "commit", "-m", "initial")
	runGit(workDir, "checkout", "-b", parentExtra)
	runGit(workDir, "checkout", "-b", parentMain)

	r := &runner{
		runDir:  t.TempDir(),
		managed: map[int]struct{}{},
	}
	err := r.renameForkBranches(context.Background(), StartReq{
		Session:        childID,
		ForkFromID:     parentID,
		WorkspaceGuest: workDir,
		Cwd:            workDir,
	}, os.Environ())
	if err != nil {
		t.Fatalf("renameForkBranches failed: %v", err)
	}

	wantHead := brand.Name + "/" + childID + "/work"
	if got := runGit(workDir, "rev-parse", "--abbrev-ref", "HEAD"); got != wantHead {
		t.Fatalf("HEAD branch = %q, want %q", got, wantHead)
	}
	branches := runGit(workDir, "for-each-ref", "--format=%(refname:short)", "refs/heads/")
	if !strings.Contains(branches, wantHead) {
		t.Errorf("missing renamed branch %q in %q", wantHead, branches)
	}
	wantExtra := brand.Name + "/" + childID + "/side"
	if !strings.Contains(branches, wantExtra) {
		t.Errorf("missing renamed extra branch %q in %q", wantExtra, branches)
	}
	if strings.Contains(branches, brand.Name+"/"+parentID+"/") {
		t.Errorf("parent prefix branches still exist: %q", branches)
	}
	if !strings.Contains(branches, "main") {
		t.Errorf("main branch should remain untouched: %q", branches)
	}

	// Verify a subsequent commit lands on refs/heads/<brand>/<childID>/work.
	if err := os.WriteFile(filepath.Join(workDir, "child.txt"), []byte("from child\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(workDir, "add", "child.txt")
	runGit(workDir, "commit", "-m", "child commit")
	if got := runGit(workDir, "symbolic-ref", "HEAD"); got != "refs/heads/"+wantHead {
		t.Fatalf("commit landed on %q, want refs/heads/%s", got, wantHead)
	}
}

func TestGuestFreezeFailedThawPreservesHandleAndRetries(t *testing.T) {
	var thawCalls atomic.Int32
	ctl, cleanup := startFreezeTestRunner(t, RunOptions{
		SessionMount: "/fake/session",
		FreezeFS: func(string) (any, error) {
			return "handle-retry", nil
		},
		ThawFS: func(handle any) error {
			if handle != "handle-retry" {
				t.Errorf("thaw handle = %v, want handle-retry", handle)
			}
			if thawCalls.Add(1) == 1 {
				return errors.New("injected EBUSY")
			}
			return nil
		},
	})
	defer cleanup()

	r1 := ctlCallTest(t, ctl, 1, "freeze", FreezeReq{MaxMS: 5000})
	if !r1.OK {
		t.Fatalf("freeze failed: %+v", r1.Error)
	}

	// First thaw fails and must keep the freezer in frozen state with its handle.
	r2 := ctlCallTest(t, ctl, 2, "thaw", map[string]any{})
	if r2.OK || r2.Error == nil || r2.Error.Code != "freeze_failed" {
		t.Fatalf("first thaw = %+v, want freeze_failed", r2)
	}
	if thawCalls.Load() != 1 {
		t.Fatalf("thawCalls after first thaw = %d, want 1", thawCalls.Load())
	}

	// Second thaw must actually invoke ThawFS again and succeed.
	r3 := ctlCallTest(t, ctl, 3, "thaw", map[string]any{})
	if !r3.OK {
		t.Fatalf("second thaw failed: %+v", r3.Error)
	}
	if thawCalls.Load() != 2 {
		t.Fatalf("thawCalls after second thaw = %d, want 2", thawCalls.Load())
	}

	// Third thaw is now a no-op since the filesystem thawed cleanly.
	r4 := ctlCallTest(t, ctl, 4, "thaw", map[string]any{})
	if !r4.OK {
		t.Fatalf("third thaw failed: %+v", r4.Error)
	}
	if thawCalls.Load() != 2 {
		t.Fatalf("thawCalls after idempotent thaw = %d, want 2", thawCalls.Load())
	}
}

func TestGuestFreezeAutoThawRetriesAndRetainsHandleOnFailure(t *testing.T) {
	oldDelay := autoThawRetryDelay
	autoThawRetryDelay = 15 * time.Millisecond
	t.Cleanup(func() { autoThawRetryDelay = oldDelay })

	t.Run("transient failure succeeds on retry", func(t *testing.T) {
		var thawCalls atomic.Int32
		succeeded := make(chan struct{}, 1)
		f := newFSFreezer(RunOptions{
			SessionMount: "/fake/session",
			FreezeFS:     func(string) (any, error) { return "h1", nil },
			ThawFS: func(handle any) error {
				if handle != "h1" {
					t.Errorf("handle = %v, want h1", handle)
				}
				if thawCalls.Add(1) == 1 {
					return errors.New("transient thaw error")
				}
				succeeded <- struct{}{}
				return nil
			},
		})
		if _, perr := f.freeze(20, false); perr != nil {
			t.Fatalf("freeze: %+v", perr)
		}
		select {
		case <-succeeded:
		case <-time.After(2 * time.Second):
			t.Fatal("auto-thaw retry did not succeed")
		}
		if thawCalls.Load() != 2 {
			t.Fatalf("thawCalls = %d, want 2", thawCalls.Load())
		}
		if err := f.thawNow(); err != nil {
			t.Fatalf("thawNow after auto-thaw recovery: %v", err)
		}
		if thawCalls.Load() != 2 {
			t.Fatalf("thawCalls after idempotent thawNow = %d, want 2", thawCalls.Load())
		}
	})

	t.Run("exhausted auto-thaw retries still allow explicit thaw", func(t *testing.T) {
		var thawCalls atomic.Int32
		failAll := atomic.Bool{}
		failAll.Store(true)
		doneRetries := make(chan struct{}, 1)
		f := newFSFreezer(RunOptions{
			SessionMount: "/fake/session",
			FreezeFS:     func(string) (any, error) { return "h2", nil },
			ThawFS: func(handle any) error {
				if handle != "h2" {
					t.Errorf("handle = %v, want h2", handle)
				}
				n := thawCalls.Add(1)
				if failAll.Load() {
					if n == 1+maxAutoThawRetries {
						doneRetries <- struct{}{}
					}
					return errors.New("persistent thaw error")
				}
				return nil
			},
		})
		if _, perr := f.freeze(15, false); perr != nil {
			t.Fatalf("freeze: %+v", perr)
		}
		select {
		case <-doneRetries:
		case <-time.After(2 * time.Second):
			t.Fatalf("auto-thaw retries did not exhaust (calls=%d)", thawCalls.Load())
		}

		// Now allow thaw to succeed and verify explicit thaw still holds the handle.
		failAll.Store(false)
		if err := f.thawNow(); err != nil {
			t.Fatalf("explicit thawNow after exhausted auto-thaw: %v", err)
		}
		if want := int32(1 + maxAutoThawRetries + 1); thawCalls.Load() != want {
			t.Fatalf("thawCalls = %d, want %d", thawCalls.Load(), want)
		}
	})
}

func TestGuestFreezeConcurrentThawWaitsForInFlightFreeze(t *testing.T) {
	inFreeze := make(chan struct{})
	releaseFreeze := make(chan struct{})
	var thaws atomic.Int32
	f := newFSFreezer(RunOptions{
		SessionMount: "/fake/session",
		FreezeFS: func(string) (any, error) {
			close(inFreeze)
			<-releaseFreeze
			return "h-race", nil
		},
		ThawFS: func(handle any) error {
			if handle != "h-race" {
				t.Errorf("thaw handle = %v, want h-race", handle)
			}
			thaws.Add(1)
			return nil
		},
	})

	freezeDone := make(chan *proto.Error, 1)
	go func() {
		_, perr := f.freeze(5000, false)
		freezeDone <- perr
	}()

	<-inFreeze
	thawDone := make(chan error, 1)
	go func() {
		thawDone <- f.thawNow()
	}()

	select {
	case err := <-thawDone:
		t.Fatalf("thawNow returned early (%v) while freeze was still in flight", err)
	case <-time.After(40 * time.Millisecond):
	}

	close(releaseFreeze)
	if perr := <-freezeDone; perr != nil {
		t.Fatalf("freeze failed: %+v", perr)
	}
	select {
	case err := <-thawDone:
		if err != nil {
			t.Fatalf("thawNow failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("thawNow did not complete after freeze finished")
	}
	if thaws.Load() != 1 {
		t.Fatalf("thaws = %d, want 1", thaws.Load())
	}
	// Must now be thawed (second thaw is a no-op).
	if err := f.thawNow(); err != nil {
		t.Fatalf("second thawNow: %v", err)
	}
	if thaws.Load() != 1 {
		t.Fatalf("thaws after second thaw = %d, want 1", thaws.Load())
	}
}

func TestGuestFreezeFailedExplicitThawRearmsWatchdog(t *testing.T) {
	oldDelay := autoThawRetryDelay
	autoThawRetryDelay = 20 * time.Millisecond
	t.Cleanup(func() { autoThawRetryDelay = oldDelay })

	var calls atomic.Int32
	recovered := make(chan struct{}, 1)
	f := newFSFreezer(RunOptions{
		SessionMount: "/fake/session",
		FreezeFS:     func(string) (any, error) { return "h-rearm", nil },
		ThawFS: func(handle any) error {
			if handle != "h-rearm" {
				t.Errorf("thaw handle = %v, want h-rearm", handle)
			}
			if calls.Add(1) == 1 {
				return errors.New("transient FITHAW error")
			}
			recovered <- struct{}{}
			return nil
		},
	})

	if _, perr := f.freeze(5000, false); perr != nil {
		t.Fatalf("freeze failed: %+v", perr)
	}
	if err := f.thawNow(); err == nil {
		t.Fatal("expected first thawNow to fail")
	}
	select {
	case <-recovered:
	case <-time.After(2 * time.Second):
		t.Fatalf("rearmed watchdog did not recover after failed explicit thaw (calls=%d)", calls.Load())
	}
	if calls.Load() != 2 {
		t.Fatalf("thaw calls = %d, want 2", calls.Load())
	}
	// Verify filesystem is now thawed.
	if err := f.thawNow(); err != nil {
		t.Fatalf("thawNow after recovery: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("thaw calls after idempotent thawNow = %d, want 2", calls.Load())
	}
}
