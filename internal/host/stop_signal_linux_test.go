//go:build linux

package host_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/testhome"
)

// TestStopWithTheHostDuringReadyEvent holds paths.EventsLock while a none-wall
// session finishes startup so the supervisor blocks inside emitSandboxReady()
// right after acceptLoop() and s.save(false) have made the session observable
// to callers. Delivering SIGTERM in that window must still be caught by the
// supervisor (not SIG_DFL), persist Status.Source == "system", and remove all
// sockets once the lock is released.
func TestStopWithTheHostDuringReadyEvent(t *testing.T) {
	hosttest.New(t)

	lockPath := paths.EventsLock()
	if err := paths.EnsurePrivateDir(filepath.Dir(lockPath)); err != nil {
		t.Fatal(err)
	}
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(lockFile.Fd()), unix.LOCK_EX); err != nil {
		_ = lockFile.Close()
		t.Fatal(err)
	}
	locked := true
	unlock := func() {
		if !locked {
			return
		}
		locked = false
		_ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN)
		_ = lockFile.Close()
	}
	defer unlock()

	s := start(t, "sys-early-term", "sleep", "60")
	pid := hosttest.HolderPID(t, s.ID)

	// Give the supervisor a brief moment to enter emitSandboxReady -> flock;
	// EventsLog must still be absent because EventsLock is held.
	time.Sleep(50 * time.Millisecond)
	if _, err := os.Stat(paths.EventsLog()); !os.IsNotExist(err) {
		t.Fatalf("events log %s appeared while EventsLock was held: %v", paths.EventsLog(), err)
	}

	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	// Keep EventsLock held briefly after SIGTERM so an unfixed supervisor
	// without signal.Notify registered before acceptLoop/save dies immediately
	// via SIG_DFL.
	time.Sleep(50 * time.Millisecond)
	unlock()

	if err := hosttest.Reap(pid, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	m := manifest(t, s.ID)
	if m.Status.State == host.StateExited || m.Status.State == host.StateErrored || m.Status.Source != "system" {
		t.Errorf("a session stopped with the host during startup must stay restorable: %+v", m.Status)
	}
	for _, sock := range []string{paths.Socket(s.ID), paths.GuestHookSocket(s.ID), paths.HookSocket(s.ID)} {
		if _, err := os.Stat(sock); !os.IsNotExist(err) {
			t.Errorf("socket %s is still there: %v", sock, err)
		}
	}
}

// TestGuestHolderCatchesImmediateSIGTERM verifies that RunHolder registers
// SIGTERM before publishing its "started" guest event: sending SIGTERM as soon
// as the event pipe reports started must exit cleanly (code 0, not SIG_DFL),
// kill the agent process group, save Source == "system", and remove sockets.
func TestGuestHolderCatchesImmediateSIGTERM(t *testing.T) {
	hosttest.New(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for i := range 10 {
		dir := testhome.TempDir(t, "gh")
		runDir := filepath.Join(dir, "g", "s")
		if err := os.MkdirAll(runDir, 0o700); err != nil {
			t.Fatal(err)
		}
		id := host.NewID()
		sock := filepath.Join(runDir, "holder.sock")
		hook := filepath.Join(runDir, "hook.sock")
		man := filepath.Join(runDir, "manifest.json")
		logPath := filepath.Join(runDir, "holder.log")

		cfg := host.GuestStartConfig{
			Manifest: host.Manifest{
				Schema: 1,
				ID:     id,
				Name:   "early-sigterm",
				Agent:  host.AgentInfo{Kind: "custom", Argv: []string{"sleep", "60"}},
				Cwd:    dir,
				Env:    os.Environ(),
				Term:   host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
			},
		}
		cfgBytes, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		evR, evW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), exe, "holder", id)
		cmd.Stdin = bytes.NewReader(cfgBytes)
		cmd.ExtraFiles = []*os.File{evW}
		cmd.Env = append(os.Environ(),
			brand.Env("GUEST_SOCKET")+"="+sock,
			brand.Env("GUEST_HOOK_SOCKET")+"="+hook,
			brand.Env("GUEST_MANIFEST")+"="+man,
			brand.Env("GUEST_LOG")+"="+logPath,
			brand.Env("GUEST_EVENTS_FD")+"=3",
		)
		if err := cmd.Start(); err != nil {
			_ = evR.Close()
			_ = evW.Close()
			t.Fatalf("iter %d: start holder: %v", i, err)
		}
		_ = evW.Close()

		line, err := bufio.NewReader(evR).ReadBytes('\n')
		if err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			_ = evR.Close()
			t.Fatalf("iter %d: read started event: %v", i, err)
		}
		var ev host.GuestEvent
		if err := json.Unmarshal(line, &ev); err != nil || ev.Type != "started" || ev.AgentPID <= 0 {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			_ = evR.Close()
			t.Fatalf("iter %d: unexpected first event %q (%v)", i, line, err)
		}

		// Deliver SIGTERM immediately upon receiving "started".
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			_ = evR.Close()
			t.Fatalf("iter %d: signal holder: %v", i, err)
		}
		waitErr := cmd.Wait()
		_ = evR.Close()
		if waitErr != nil {
			_ = syscall.Kill(-ev.AgentPID, syscall.SIGKILL)
			t.Fatalf("iter %d: guest holder did not exit cleanly on SIGTERM (likely hit SIG_DFL): %v", i, waitErr)
		}
		if err := hosttest.Reap(ev.AgentPID, 5*time.Second); err != nil {
			t.Fatalf("iter %d: agent PID %d outlived guest holder: %v", i, ev.AgentPID, err)
		}
		m, err := host.LoadManifestPath(man)
		if err != nil {
			t.Fatalf("iter %d: load guest manifest: %v", i, err)
		}
		if m.Status.State == host.StateExited || m.Status.State == host.StateErrored || m.Status.Source != "system" {
			t.Errorf("iter %d: guest manifest after SIGTERM = %+v, want restorable Source=\"system\"", i, m.Status)
		}
		for _, p := range []string{sock, hook} {
			if _, err := os.Stat(p); !os.IsNotExist(err) {
				t.Errorf("iter %d: guest socket %s still present: %v", i, p, err)
			}
		}
	}
}
