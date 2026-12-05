//go:build linux

package supervisor

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/sandbox"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall/process"
)

func TestSupervisorProcessWallSetupScriptEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	probe := process.Driver{}.Probe(ctx)
	if !probe.OK {
		t.Skipf("process wall unavailable on this host: %s (%s)", probe.Reason, probe.Fix)
	}

	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	img, _ := seedSupervisorTestImage(t)

	helperBin := filepath.Join(tmp, "bin", brand.HostBinary)
	if err := os.MkdirAll(filepath.Dir(helperBin), 0o700); err != nil {
		t.Fatal(err)
	}
	ldflags := "-X github.com/iamlakshya/" + brand.Name + "/internal/version.Version=" + version.Version
	buildCmd := exec.CommandContext(ctx, "go", "build", "-buildvcs=false", "-ldflags", ldflags, "-o", helperBin, "../../cmd/host")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build cmd/host: %v\n%s", err, string(out))
	}

	wsHost := filepath.Join(tmp, "myrepo")
	setupHost := filepath.Join(wsHost, "."+brand.Name, "setup")
	if err := os.MkdirAll(filepath.Dir(setupHost), 0o700); err != nil {
		t.Fatal(err)
	}
	setupBody := "#!/bin/sh\nset -e\necho \"SETUP_OUT uid=$(id -u) user=$USER hook=$" + brand.Env("HOOK") + " proxy=$HTTP_PROXY dir=$" + brand.Env("SESSION_DIR") + "\"\n"
	if err := os.WriteFile(setupHost, []byte(setupBody), 0o755); err != nil {
		t.Fatal(err)
	}
	inspected := sandbox.InspectSetupScripts(wsHost, wsHost)
	if inspected == nil || !inspected.HasSetup {
		t.Fatalf("InspectSetupScripts = %+v, want HasSetup", inspected)
	}

	runCycle := func(id string, m *host.Manifest) (termOut string, events []api.WatchEvent) {
		t.Helper()
		if err := m.Save(); err != nil {
			t.Fatalf("save manifest: %v", err)
		}
		sb := NewProcessSandbox(id, helperBin, m)
		supDone := make(chan error, 1)
		go func() {
			supDone <- runTestSupervisor(id, sb, Options{
				HeartbeatTimeout: 10 * time.Second,
				TickInterval:     200 * time.Millisecond,
				StopGrace:        3 * time.Second,
				EgressExe:        helperBin,
			})
		}()

		var conn net.Conn
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			var derr error
			conn, derr = net.DialTimeout("unix", paths.Socket(id), time.Second)
			if derr == nil {
				if lm, lerr := host.LoadManifest(id); lerr == nil && lm.Status.State != host.StateStarting {
					break
				}
				_ = conn.Close()
				conn = nil
			}
			select {
			case err := <-supDone:
				t.Fatalf("supervisor exited early: %v", err)
			default:
			}
			time.Sleep(50 * time.Millisecond)
		}
		if conn == nil {
			t.Fatal("timed out waiting for supervisor socket")
		}
		defer conn.Close()

		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		w := proto.NewWriter(conn)
		r := bufio.NewReader(conn)
		if err := w.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version}); err != nil {
			t.Fatalf("hello: %v", err)
		}
		if f, err := proto.Read(r); err != nil || f.Type != proto.THello {
			t.Fatalf("read hello: %v", err)
		}
		if err := w.WriteJSON(proto.TAttach, proto.Attach{Session: id, Cols: 80, Rows: 24, LastOffset: 0}); err != nil {
			t.Fatalf("attach: %v", err)
		}
		var outBuf strings.Builder
		for {
			f, err := proto.Read(r)
			if err != nil {
				break
			}
			if f.Type == proto.TOutput {
				if _, data, derr := proto.DecodeOutput(f.Payload); derr == nil {
					outBuf.Write(data)
				}
			}
			if f.Type == proto.TEnded {
				break
			}
		}
		_ = conn.Close()
		// Wait briefly for the supervisor to finish processing events and exit or stop.
		killDeadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(killDeadline) {
			evs, _ := host.ReadWatchEvents(id, 50)
			for _, ev := range evs {
				if ev.Event == api.EventSetupDone || ev.Event == api.EventSetupFailed || ev.Event == api.EventEnded {
					events = evs
				}
			}
			if len(events) > 0 {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		// Stop the supervisor cleanly.
		if kc, kerr := net.DialTimeout("unix", paths.Socket(id), time.Second); kerr == nil {
			_ = kc.SetDeadline(time.Now().Add(5 * time.Second))
			kw := proto.NewWriter(kc)
			kr := bufio.NewReader(kc)
			_ = kw.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version})
			_, _ = proto.Read(kr)
			_ = kw.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: "kill"})
			_, _ = proto.Read(kr)
			_ = kc.Close()
		}
		select {
		case err := <-supDone:
			if err != nil {
				t.Fatalf("supervisor exit error: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for supervisor to stop")
		}
		finalEvents, _ := host.ReadWatchEvents(id, 100)
		return outBuf.String(), finalEvents
	}

	makeManifest := func(id, scriptGuest, sha string, resuming bool) *host.Manifest {
		now := time.Now().UTC()
		labels := map[string]string{}
		if resuming {
			labels["resumed_at"] = now.Add(time.Second).Format(time.RFC3339Nano)
		}
		return &host.Manifest{
			Schema:     1,
			ID:         id,
			Name:       "myrepo",
			CreatedAt:  now,
			Agent:      host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh", "-c", "echo AGENT_RAN"}},
			Cwd:        "/work/myrepo",
			SetupHook:  scriptGuest,
			ResumeHook: scriptGuest,
			RunHook:    scriptGuest,
			SetupHash:  inspected.Hash,
			Labels:     labels,
			Env: []string{
				"HOME=" + process.GuestHome,
				"USER=agent",
				"LOGNAME=agent",
				"LANG=C.UTF-8",
				"PATH=/usr/local/bin:/usr/bin:/bin",
				"TERM=xterm-256color",
				"HTTP_PROXY=" + process.GuestProxyURL,
				"HTTPS_PROXY=" + process.GuestProxyURL,
				"NO_PROXY=localhost,127.0.0.1,::1",
			},
			Term:   host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
			Run:    host.Runtime{Socket: paths.Socket(id), BootID: host.BootID(), StartedAt: now},
			Status: host.Status{State: host.StateStarting, Since: now},
			Image:  img,
			Wall: &host.WallRecord{
				Level:              "process",
				Driver:             process.DriverName,
				Version:            probe.Version,
				Preset:             string(egress.PresetLocked),
				WorkspaceHost:      wsHost,
				WorkspaceGuest:     "/work/myrepo",
				SetupRootGuest:     "/work/myrepo",
				SetupScriptSHA256:  sha,
				ResumeScriptSHA256: sha,
				StateDirs:          []string{".claude/projects"},
				At:                 now,
			},
		}
	}

	scriptGuest := "/work/myrepo/." + brand.Name + "/setup"

	// 1. Passing setup script runs inside process wall as uid 1000 / user agent
	//    under egress proxy, streams to terminal, and raises setup_done.
	out1, evs1 := runCycle("pwsu0001", makeManifest("pwsu0001", scriptGuest, inspected.SetupSHA256, false))
	for _, want := range []string{"SETUP_OUT uid=1000 user=agent hook=setup proxy=" + process.GuestProxyURL + " dir=/work/myrepo", "AGENT_RAN"} {
		if !strings.Contains(out1, want) {
			t.Errorf("start output missing %q:\n%s", want, out1)
		}
	}
	foundDone := false
	for _, ev := range evs1 {
		if ev.Event == api.EventSetupDone && ev.ExitCode != nil && *ev.ExitCode == 0 {
			foundDone = true
		}
	}
	if !foundDone {
		t.Fatalf("expected setup_done watch event (exit_code=0), got %+v", evs1)
	}
	setupLog1, err := os.ReadFile(paths.SetupLog("pwsu0001"))
	if err != nil {
		t.Fatalf("read setup.log for pwsu0001: %v", err)
	}
	if !strings.Contains(string(setupLog1), "SETUP_OUT uid=1000 user=agent hook=setup") {
		t.Errorf("pwsu0001 setup.log missing setup output:\n%s", string(setupLog1))
	}
	if strings.Contains(string(setupLog1), "AGENT_RAN") {
		t.Errorf("pwsu0001 setup.log leaked agent output:\n%s", string(setupLog1))
	}

	// 2. Resume runs the idempotent setup script with hook env var set to resume and raises setup_done.
	out2, evs2 := runCycle("pwsu0002", makeManifest("pwsu0002", scriptGuest, inspected.SetupSHA256, true))
	if !strings.Contains(out2, "hook=resume") || !strings.Contains(out2, "AGENT_RAN") {
		t.Errorf("resume output missing hook=resume/AGENT_RAN:\n%s", out2)
	}
	foundResumeDone := false
	for _, ev := range evs2 {
		if ev.Event == api.EventSetupDone && ev.Reason == "resume" {
			foundResumeDone = true
		}
	}
	if !foundResumeDone {
		t.Fatalf("expected setup_done (reason=resume) watch event, got %+v", evs2)
	}

	// 3. Tampered script is skipped inside guest init (SHA-256 mismatch) and agent still runs.
	if err := os.WriteFile(setupHost, []byte("#!/bin/sh\necho TAMPERED_SHOULD_NOT_RUN\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	out3, evs3 := runCycle("pwsu0003", makeManifest("pwsu0003", scriptGuest, inspected.SetupSHA256, true))
	if strings.Contains(out3, "TAMPERED_SHOULD_NOT_RUN") {
		t.Fatalf("tampered script ran despite SHA-256 mismatch:\n%s", out3)
	}
	if !strings.Contains(out3, "skipped "+scriptGuest) || !strings.Contains(out3, "AGENT_RAN") {
		t.Errorf("tampered skip output missing notice/AGENT_RAN:\n%s", out3)
	}
	for _, ev := range evs3 {
		if ev.Event == api.EventSetupDone || ev.Event == api.EventSetupFailed {
			t.Fatalf("tampered script must not emit setup_done/setup_failed: %+v", ev)
		}
	}

	// 4. Failing setup script exits 7, prints banner, starts agent anyway, and emits setup_failed (exit_code=7).
	if err := os.WriteFile(setupHost, []byte("#!/bin/sh\necho FAILING_SETUP\nexit 7\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	failInspected := sandbox.InspectSetupScripts(wsHost, wsHost)
	out4, evs4 := runCycle("pwsu0004", makeManifest("pwsu0004", scriptGuest, failInspected.SetupSHA256, false))
	if !strings.Contains(out4, "FAILING_SETUP") || !strings.Contains(out4, "exited with 7; the agent starts anyway") || !strings.Contains(out4, "AGENT_RAN") {
		t.Errorf("failing setup output unexpected:\n%s", out4)
	}
	foundFail := false
	for _, ev := range evs4 {
		if ev.Event == api.EventSetupFailed && ev.ExitCode != nil && *ev.ExitCode == 7 {
			foundFail = true
		}
	}
	if !foundFail {
		t.Fatalf("expected setup_failed (exit_code=7) watch event, got %+v", evs4)
	}
	setupLog4, err := os.ReadFile(paths.SetupLog("pwsu0004"))
	if err != nil {
		t.Fatalf("read setup.log for pwsu0004: %v", err)
	}
	if !strings.Contains(string(setupLog4), "FAILING_SETUP") || !strings.Contains(string(setupLog4), "exited with 7") {
		t.Errorf("pwsu0004 setup.log missing failure output:\n%s", string(setupLog4))
	}
	if strings.Contains(string(setupLog4), "AGENT_RAN") {
		t.Errorf("pwsu0004 setup.log leaked agent output:\n%s", string(setupLog4))
	}
}
