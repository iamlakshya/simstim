package host

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestWaitStartedWaitsForTheHolder(t *testing.T) {
	alertHome(t)
	m := &Manifest{Schema: 1, ID: NewID(), Status: Status{State: StateStarting}}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(150 * time.Millisecond)
		mm := *m
		mm.Run.AgentPID, mm.Status.State = 4242, StateWorking
		_ = mm.Save()
	}()
	got := waitStarted(m.ID, 5*time.Second)
	if got == nil || got.Run.AgentPID != 4242 {
		t.Fatalf("waitStarted returned %+v before the holder wrote its start", got)
	}
	if got := waitStarted("nosuchsession", 50*time.Millisecond); got != nil {
		t.Fatalf("a missing session gave %+v", got)
	}
}

func TestStartFailedMessageNeverEmpty(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "supervisor.log")
	logBody := strings.Join([]string{
		`time=2026-11-28T00:00:00Z level=INFO msg="supervisor starting" session=abcd2345`,
		`time=2026-11-28T00:00:00Z level=ERROR msg="sandbox start failed" err="boom"`,
		`time=2026-11-28T00:00:00Z level=INFO msg="session socket open" peer_check=false`,
	}, "\n") + "\n"
	if err := os.WriteFile(logPath, []byte(logBody), 0o600); err != nil {
		t.Fatal(err)
	}

	code := 3
	if got := startFailedMessage(&Manifest{Status: Status{State: StateErrored, Reason: "exec format error"}}, logPath, 0); got != "exec format error" {
		t.Fatalf("explicit reason = %q, want exec format error", got)
	}
	if got := startFailedMessage(&Manifest{Status: Status{State: StateErrored}}, logPath, 0); !strings.Contains(got, "sandbox start failed: boom") {
		t.Fatalf("error log fallback = %q, want sandbox start failed: boom", got)
	}
	// When no ERROR line exists after from, fall back to exit code / signal / generic text.
	if got := startFailedMessage(&Manifest{Status: Status{State: StateErrored, ExitCode: &code}}, logPath, int64(len(logBody))); !strings.Contains(got, "exit code 3") {
		t.Fatalf("exit code fallback = %q, want exit code 3", got)
	}
	if got := startFailedMessage(&Manifest{Status: Status{State: StateErrored, Signal: "killed"}}, "", 0); !strings.Contains(got, "signal killed") {
		t.Fatalf("signal fallback = %q, want signal killed", got)
	}
	if got := startFailedMessage(&Manifest{Status: Status{State: StateErrored}}, "", 0); got == "" {
		t.Fatal("empty fallback returned empty string")
	}

	pe := startFailedError(errors.New(""))
	if pe.Code != "start_failed" || pe.Message == "" || pe.Hint == "" {
		t.Fatalf("startFailedError(\"\") = %+v, want non-empty message and hint", pe)
	}
	peTry := startFailedError(errors.New("build microvm tools image failed: no space left. Try: free disk space under /var/lib"))
	if peTry.Code != "start_failed" || peTry.Message != "build microvm tools image failed: no space left" || peTry.Hint != "free disk space under /var/lib" {
		t.Fatalf("startFailedError(Try:) = %+v, want split message and Try hint", peTry)
	}
	origPE := UserError("tools_build_failed", "cannot read helper", "reinstall helper")
	if got := startFailedError(origPE); got != origPE {
		t.Fatalf("startFailedError(*proto.Error) = %+v, want %+v", got, origPE)
	}
}

func TestWaitSocketLogNeverReturnsEmptyErrorAndIgnoresStartedAgentExit(t *testing.T) {
	alertHome(t)
	id1 := NewID()
	m1 := &Manifest{Schema: 1, ID: id1, Status: Status{State: StateErrored}}
	if err := m1.Save(); err != nil {
		t.Fatal(err)
	}
	err := waitSocketLog(id1, paths.SupervisorLog(id1), 0, time.Second)
	if err == nil || strings.TrimSpace(err.Error()) == "" {
		t.Fatalf("waitSocketLog on empty-reason errored manifest = %v, want non-empty error", err)
	}

	// An agent that started (AgentPID != 0) and exited non-zero is not a start failure.
	id2 := NewID()
	code := 3
	m2 := &Manifest{
		Schema: 1,
		ID:     id2,
		Run:    Runtime{AgentPID: 4242},
		Status: Status{State: StateErrored, ExitCode: &code},
	}
	if err := m2.Save(); err != nil {
		t.Fatal(err)
	}
	sock := paths.Socket(id2)
	if err := paths.EnsurePrivateDir(filepath.Dir(sock)); err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(80 * time.Millisecond)
		ln, lerr := ListenPrivate(sock, "test socket")
		if lerr == nil {
			t.Cleanup(func() {
				_ = ln.Close()
				_ = os.Remove(sock)
			})
		}
	}()
	if err := waitSocketLog(id2, paths.SupervisorLog(id2), 0, 2*time.Second); err != nil {
		t.Fatalf("waitSocketLog failed for started-then-exited agent: %v", err)
	}

	// lastErrorLogLine reads at most maxErrorLogTailBytes and skips lines before from.
	bigLog := filepath.Join(t.TempDir(), "holder.log")
	prefix := strings.Repeat("time=2026-01-01 level=INFO msg=noise\n", 4000) // ~148 KiB > 64 KiB
	earlyErr := "time=2026-01-01 level=ERROR msg=\"old error\"\n"
	tailErr := "time=2026-01-01 level=ERROR msg=\"tail error\"\n"
	full := earlyErr + prefix + tailErr
	if err := os.WriteFile(bigLog, []byte(full), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := lastErrorLogLine(bigLog, 0); !strings.Contains(got, "tail error") {
		t.Fatalf("lastErrorLogLine(bigLog, 0) = %q, want tail error", got)
	}
	// An error older than maxErrorLogTailBytes before EOF must not trigger an unbounded read.
	onlyEarly := earlyErr + prefix
	if err := os.WriteFile(bigLog, []byte(onlyEarly), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := lastErrorLogLine(bigLog, 0); got != "" {
		t.Fatalf("lastErrorLogLine(oversized prefix only) = %q, want empty beyond tail cap", got)
	}
}

func TestDigestMismatchErrorPropagation(t *testing.T) {
	alertHome(t)
	runDir := testhome.TempDir(t, "dm")
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	// 1. Fast supervisor exit before socket connects: waitSocketLog + startFailedError
	// must keep Code == "digest_mismatch" and the host upgrade hint.
	idFast := NewID()
	mFast := &Manifest{
		Schema:   1,
		ID:       idFast,
		HostName: "devbox",
		Status: Status{
			State:  StateErrored,
			Source: "digest_mismatch",
			Reason: "vmm cloud-hypervisor digest mismatch",
		},
	}
	if err := mFast.Save(); err != nil {
		t.Fatal(err)
	}
	wErr := waitSocketLog(idFast, paths.SupervisorLog(idFast), 0, time.Second)
	pe := startFailedError(wErr)
	wantHint := brand.Name + " host upgrade devbox"
	if pe.Code != "digest_mismatch" || pe.Hint != wantHint || !strings.Contains(pe.Message, "digest mismatch") {
		t.Fatalf("waitSocketLog/startFailedError = %+v, want code=digest_mismatch hint=%q", pe, wantHint)
	}

	// Unnamed host uses <host> placeholder; non-digest errors still return start_failed.
	unnamed := erroredStartError(&Manifest{Status: Status{State: StateErrored, Source: "digest_mismatch", Reason: "bad kernel"}}, "", 0)
	if unnamed.Code != "digest_mismatch" || unnamed.Hint != brand.Name+" host upgrade <host>" {
		t.Fatalf("unnamed digest_mismatch = %+v", unnamed)
	}
	other := erroredStartError(&Manifest{Status: Status{State: StateErrored, Source: "start", Reason: "boom"}}, "", 0)
	if other.Code != "start_failed" {
		t.Fatalf("non-digest erroredStartError = %+v, want start_failed", other)
	}

	// 2. Resume on a stopped walled session must preserve digest_mismatch on both
	// fast exit (via waitSocketLog) and post-socket exit (via waitStarted in startAgain).
	for _, tc := range []struct {
		name     string
		fastExit bool
	}{
		{name: "resume-fast-exit", fastExit: true},
		{name: "resume-post-socket-exit", fastExit: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cwd := t.TempDir()
			id := NewID()
			m := &Manifest{
				Schema:   1,
				ID:       id,
				HostName: "mybox",
				Cwd:      cwd,
				Agent:    AgentInfo{Kind: "shell", Argv: []string{"/bin/sh", "-c", "true"}},
				Wall:     &WallRecord{Level: api.LevelMicroVM, Driver: "chv", Preset: "open"},
				Status:   Status{State: StateStopped, Since: time.Now().UTC()},
			}
			if err := m.Save(); err != nil {
				t.Fatal(err)
			}

			oldSup := startSupervisor
			t.Cleanup(func() { startSupervisor = oldSup })
			startSupervisor = func(mm *Manifest) error {
				cur, lerr := LoadManifest(mm.ID)
				if lerr != nil {
					return lerr
				}
				cur.Status = Status{
					State:  StateErrored,
					Source: "digest_mismatch",
					Reason: "kernel vmlinux digest mismatch",
				}
				if serr := cur.Save(); serr != nil {
					return serr
				}
				if tc.fastExit {
					return waitSocketLog(mm.ID, paths.SupervisorLog(mm.ID), 0, time.Second)
				}
				return nil
			}

			_, rerr := Resume(api.ResumeArgs{ID: id})
			var got *proto.Error
			if !errors.As(rerr, &got) {
				t.Fatalf("Resume error = %T (%v), want *proto.Error", rerr, rerr)
			}
			want := brand.Name + " host upgrade mybox"
			if got.Code != "digest_mismatch" || got.Hint != want || !strings.Contains(got.Message, "kernel vmlinux digest mismatch") {
				t.Fatalf("Resume = %+v, want code=digest_mismatch hint=%q", got, want)
			}
		})
	}
}

func TestLookPathAndStartExecErrorForWalledAndUnwalledSessions(t *testing.T) {
	const img = "docker.io/library/buildpack-deps:trixie-scm"
	emptyPath := t.TempDir()

	// All three walled levels (process, gvisor, microvm) say the program is not
	// in the session's image and name that image, never "on this host".
	for _, level := range []string{api.LevelProcess, api.LevelGVisor, api.LevelMicroVM} {
		m := &Manifest{
			Wall:  &WallRecord{Level: level, Driver: level},
			Image: &ManifestImage{Ref: img},
		}
		_, err := lookPathForSession(m, "shell", emptyPath)
		if err == nil {
			t.Fatalf("lookPathForSession(%s): unexpectedly succeeded", level)
		}
		want := "shell is not in the session's image " + img + " (not found on PATH)"
		if err.Error() != want {
			t.Errorf("lookPathForSession(%s) = %q, want %q", level, err.Error(), want)
		}
		if strings.Contains(err.Error(), "on this host") {
			t.Errorf("lookPathForSession(%s) leaked 'on this host': %q", level, err.Error())
		}

		// Missing absolute image binary also names the image; workspace /work path keeps exec context.
		absErr := formatStartExecError(m, "/usr/bin/nosuchprog", os.ErrNotExist)
		if !strings.Contains(absErr.Error(), "is not in the session's image "+img) || strings.Contains(absErr.Error(), "on this host") {
			t.Errorf("formatStartExecError(%s, /usr/bin/nosuchprog) = %q", level, absErr.Error())
		}
		workErr := formatStartExecError(m, "/work/nosuchprog", os.ErrNotExist)
		if !strings.Contains(workErr.Error(), "start /work/nosuchprog in a terminal") || strings.Contains(workErr.Error(), "on this host") {
			t.Errorf("formatStartExecError(%s, /work/nosuchprog) = %q", level, workErr.Error())
		}
	}

	// Unwalled sessions (nil wall, wall=none, and plain) keep "on this host".
	for _, tc := range []struct {
		name string
		m    *Manifest
	}{
		{"nil_wall", &Manifest{}},
		{"wall_none", &Manifest{Wall: &WallRecord{Level: api.LevelNone, Driver: api.LevelNone}}},
		{"wall_plain", &Manifest{Wall: &WallRecord{Level: "plain", Driver: "plain"}}},
	} {
		_, err := lookPathForSession(tc.m, "shell", emptyPath)
		if err == nil {
			t.Fatalf("lookPathForSession(%s): unexpectedly succeeded", tc.name)
		}
		want := "shell is not installed on this host (not found on PATH)"
		if err.Error() != want {
			t.Errorf("lookPathForSession(%s) = %q, want %q", tc.name, err.Error(), want)
		}
	}
}

func TestStartSessionWithNeedAttachesSessionDataAndKeepsErroredRecord(t *testing.T) {
	for _, tc := range []struct {
		name     string
		fastExit bool
	}{
		{"start_proc_error", true},
		{"errored_in_waitStarted", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			alertHome(t)
			runDir := testhome.TempDir(t, "st")
			t.Setenv("XDG_RUNTIME_DIR", runDir)

			id := NewID()
			m := &Manifest{
				Schema:   1,
				ID:       id,
				Name:     "badstart",
				HostName: "ha",
				Cwd:      t.TempDir(),
				Agent:    AgentInfo{Kind: "shell", Argv: []string{"shell"}},
				Wall:     &WallRecord{Level: api.LevelMicroVM, Driver: "chv", Preset: "open"},
				Image:    &ManifestImage{Ref: "docker.io/library/buildpack-deps:trixie-scm"},
				Limits:   Limits{MemoryMax: 512 << 20},
				Status:   Status{State: StateStarting, Since: time.Now().UTC()},
			}

			origSup := startSupervisor
			t.Cleanup(func() { startSupervisor = origSup })
			startSupervisor = func(mm *Manifest) error {
				cur, err := LoadManifest(mm.ID)
				if err != nil {
					return err
				}
				code := 127
				cur.Run.AgentPID = 0
				cur.Status = Status{
					State:    StateErrored,
					Since:    time.Now().UTC(),
					ExitCode: &code,
					Reason:   "shell is not in the session's image docker.io/library/buildpack-deps:trixie-scm (not found on PATH)",
				}
				if err := cur.Save(); err != nil {
					return err
				}
				if tc.fastExit {
					return erroredStartError(cur, sessionLogPath(cur), 0)
				}
				return nil
			}

			_, err := startSessionWithNeed(m, nil, nil)
			var pe *proto.Error
			if !errors.As(err, &pe) {
				t.Fatalf("startSessionWithNeed err = %T (%v), want *proto.Error", err, err)
			}
			if pe.Code != "start_failed" {
				t.Fatalf("pe.Code = %q, want start_failed (%+v)", pe.Code, pe)
			}
			var data api.StartFailedData
			if uerr := json.Unmarshal(pe.Data, &data); uerr != nil {
				t.Fatalf("unmarshal pe.Data (%q): %v", string(pe.Data), uerr)
			}
			if data.ID != id || data.Address != "ha/"+id {
				t.Fatalf("pe.Data = %+v, want ID=%q Address=%q", data, id, "ha/"+id)
			}
			// Errored record must remain on disk so `show` explains why it failed.
			saved, lerr := LoadManifest(id)
			if lerr != nil {
				t.Fatalf("errored session manifest was deleted: %v", lerr)
			}
			if saved.Status.State != StateErrored || !strings.Contains(saved.Status.Reason, "not in the session's image") {
				t.Fatalf("saved manifest status = %+v, want StateErrored with image reason", saved.Status)
			}
		})
	}
}
