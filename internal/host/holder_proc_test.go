package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestHost2HolderStopIdempotentAndJoinsTick(t *testing.T) {
	home := testhome.TempDir(t, "h2stop")
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	oldTick := HolderTickInterval
	HolderTickInterval = 10 * time.Millisecond
	t.Cleanup(func() { HolderTickInterval = oldTick })

	h := newTestHolder(t, "stop2345")
	if err := h.m.Save(); err != nil {
		t.Fatal(err)
	}
	if err := h.listen(); err != nil {
		t.Fatal(err)
	}
	go h.acceptLoop(h.ln, false)
	go h.acceptLoop(h.hookLn, true)
	h.life.tickDone = make(chan struct{})
	go h.tick()

	var wg sync.WaitGroup
	for i := range 4 {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			h.stop("stopped in test", n%2 == 1)
		}(i)
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("concurrent h.stop calls did not complete")
	}
	select {
	case <-h.life.tickDone:
	default:
		t.Fatal("tick goroutine was not joined by stop")
	}
	loaded, err := LoadManifest(h.id)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	if loaded.Status.Reason != "stopped in test" {
		t.Fatalf("saved reason = %q, want %q", loaded.Status.Reason, "stopped in test")
	}
}

func TestHost2HolderStepAndSetupDoNotHoldMuDuringEventsLock(t *testing.T) {
	home := testhome.TempDir(t, "h2evlock")
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	if err := paths.EnsurePrivateDir(filepath.Dir(paths.EventsLock())); err != nil {
		t.Fatal(err)
	}
	lf, err := os.OpenFile(paths.EventsLock(), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lf.Close()
	if err := unix.Flock(int(lf.Fd()), unix.LOCK_EX); err != nil {
		t.Fatalf("flock EventsLock: %v", err)
	}
	unlocked := false
	defer func() {
		if !unlocked {
			_ = unix.Flock(int(lf.Fd()), unix.LOCK_UN)
		}
	}()

	h := newTestHolder(t, "lock2345")
	h.m.Status = Status{State: StateWorking, Since: time.Now().UTC()}
	h.hookSeen = true
	h.hookBusy = false // causes step() -> updateStatus() to transition working -> idle

	stepDone := make(chan struct{})
	go func() {
		defer close(stepDone)
		h.step()
	}()

	// Wait briefly so step() reaches RecordWatchEvent (blocked on EventsLock).
	time.Sleep(40 * time.Millisecond)

	// h.mu must NOT be held while RecordWatchEvent waits on EventsLock.
	muOK := make(chan string, 1)
	go func() {
		h.mu.Lock()
		st := h.m.Status.State
		h.mu.Unlock()
		muOK <- st
	}()
	select {
	case st := <-muOK:
		if st == "" {
			t.Fatal("unexpected empty holder status")
		}
	case <-time.After(time.Second):
		t.Fatal("h.mu remained locked while RecordWatchEvent waited on EventsLock")
	}

	_ = unix.Flock(int(lf.Fd()), unix.LOCK_UN)
	unlocked = true
	select {
	case <-stepDone:
	case <-time.After(3 * time.Second):
		t.Fatal("step() did not finish after releasing EventsLock")
	}

	evs, err := ReadWatchEvents(h.id, 10)
	if err != nil {
		t.Fatalf("ReadWatchEvents: %v", err)
	}
	if len(evs) == 0 || evs[0].Event != api.EventStateChanged {
		t.Fatalf("watch events = %+v, want state_changed", evs)
	}
}

func TestHolderStopRetiresSurvivingProcessGroupDescendants(t *testing.T) {
	home := testhome.TempDir(t, "h2pgrp")
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	oldGrace, oldKillWait := holderStopSIGHUPGrace, holderPgrpKillWait
	holderStopSIGHUPGrace = 500 * time.Millisecond
	holderPgrpKillWait = 1 * time.Second
	t.Cleanup(func() {
		holderStopSIGHUPGrace = oldGrace
		holderPgrpKillWait = oldKillWait
	})

	waitPIDGone := func(t *testing.T, pid int) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("descendant pid %d survived cleanup: kill(0)=%v", pid, syscall.Kill(pid, 0))
	}

	startWithSIGHUPResistantChild := func(t *testing.T, id string, exitImmediately bool) (*Holder, int) {
		t.Helper()
		pidFile := filepath.Join(t.TempDir(), "desc.pid")
		tail := "sleep 30"
		if exitImmediately {
			tail = "exit 0"
		}
		script := fmt.Sprintf("(trap '' HUP; sleep 30 </dev/null >/dev/null 2>&1) & echo $! > %q; %s", pidFile, tail)
		cmd := exec.CommandContext(context.Background(), "/bin/sh", "-c", script)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Start(); err != nil {
			t.Fatalf("start shell: %v", err)
		}
		t.Cleanup(func() {
			if cmd.Process != nil {
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			}
		})
		// Wait until background descendant records its PID.
		var descPID int
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if b, err := os.ReadFile(pidFile); err == nil {
				if p, perr := strconv.Atoi(strings.TrimSpace(string(b))); perr == nil && p > 0 {
					descPID = p
					break
				}
			}
			time.Sleep(5 * time.Millisecond)
		}
		if descPID == 0 {
			t.Fatal("descendant did not write PID file")
		}
		h := newTestHolder(t, id)
		h.cmd = cmd
		h.life.proc.SetPID(cmd.Process.Pid)
		h.life.waitDone = make(chan struct{})
		if err := h.m.Save(); err != nil {
			t.Fatal(err)
		}
		go func() {
			defer close(h.life.waitDone)
			_ = h.life.proc.Reap(cmd)
			h.mu.Lock()
			if !h.exited {
				h.exited = true
				close(h.exitedCh)
			}
			h.mu.Unlock()
		}()
		return h, descPID
	}

	t.Run("main_agent_exits_on_sighup_descendant_ignores_sighup", func(t *testing.T) {
		h, descPID := startWithSIGHUPResistantChild(t, "pg112345", false)
		h.stop("killed by request", false)
		waitPIDGone(t, descPID)
	})

	t.Run("main_agent_already_exited_before_stop", func(t *testing.T) {
		h, descPID := startWithSIGHUPResistantChild(t, "pg223456", true)
		select {
		case <-h.exitedCh:
		case <-time.After(2 * time.Second):
			t.Fatal("main agent did not exit")
		}
		// Descendant is retired before the leader PID is reaped and released.
		waitPIDGone(t, descPID)
		h.stop("killed by request", false)
	})

	t.Run("post_reap_stop_never_signals_recycled_pgrp", func(t *testing.T) {
		h, descPID := startWithSIGHUPResistantChild(t, "pg334567", true)
		select {
		case <-h.exitedCh:
		case <-time.After(2 * time.Second):
			t.Fatal("main agent did not exit")
		}
		waitPIDGone(t, descPID)

		// Start an unrelated process group and assign it to h.cmd to simulate
		// OS PID reuse after the original group leader was reaped.
		unrelated := exec.CommandContext(context.Background(), "/bin/sh", "-c", "exec sleep 30")
		unrelated.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := unrelated.Start(); err != nil {
			t.Fatalf("start unrelated process: %v", err)
		}
		t.Cleanup(func() {
			if unrelated.Process != nil {
				_ = syscall.Kill(-unrelated.Process.Pid, syscall.SIGKILL)
				_ = unrelated.Wait()
			}
		})
		h.cmd = unrelated
		h.stop("killed by request", false)
		if err := syscall.Kill(unrelated.Process.Pid, 0); err != nil {
			t.Fatalf("Holder.stop signalled unrelated recycled process group %d: %v", unrelated.Process.Pid, err)
		}
	})
}
