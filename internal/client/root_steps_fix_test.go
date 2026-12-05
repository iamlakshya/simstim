package client_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

func TestRunRootApplyScriptRejectsEmptyOutput(t *testing.T) {
	st := client.NewStore(client.Roots{
		ConfigDir: filepath.Join(t.TempDir(), "cfg"),
		StateDir:  filepath.Join(t.TempDir(), "state"),
		CacheDir:  filepath.Join(t.TempDir(), "cache"),
	})
	ctx := client.WithStore(context.Background(), st)
	p := api.CapProbe{
		OS: "linux", Arch: "amd64", User: "me",
		UserManager: true, Linger: false, Sudo: true, SudoPasswordless: true,
	}
	plan := client.PlanRootSteps(p, api.RuntimeStatus{})
	if len(plan.Steps) == 0 {
		t.Fatal("expected linger root step")
	}

	for _, tc := range []struct {
		name string
		host client.Host
	}{
		{name: "ssh-host", host: client.Host{Name: "mybox", Trusted: true}},
		{name: "session-machine", host: client.Host{Name: "m-work", Machine: &client.Machine{Provider: "e2b", ID: "sb-1", Session: "work"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &stubRootTransport{out: []byte{}}
			err := client.RunRootApplyScript(ctx, tc.host, tr, plan, false)
			var ue *client.UserError
			if !errors.As(err, &ue) || ue.Code != "root_step_failed" {
				t.Fatalf("empty stdout err = %v, want root_step_failed", err)
			}
			if _, ok, lerr := st.LoadRootSteps(tc.host.Name); lerr != nil || ok {
				t.Fatalf("empty stdout unexpectedly recorded root steps: ok=%v err=%v", ok, lerr)
			}
		})
	}

	// Context cancellation must propagate as ctx.Err() rather than root_step_failed,
	// and non-cancel remote errors must be cleaned with CleanLine.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	h := client.Host{Name: "mybox", SSH: "mybox", Trusted: true}
	trFail := &stubRootTransport{err: errors.New("signal: killed")}
	if err := client.RunRootApplyScript(cctx, h, trFail, plan, false); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunRootApplyScript(non-interactive, cancelled) = %v, want context.Canceled", err)
	}
	if err := client.RunRootScript(cctx, h, trFail, "true", false); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunRootScript(non-interactive, cancelled) = %v, want context.Canceled", err)
	}
	trEsc := &stubRootTransport{err: errors.New("bad \x1b[31mboom\x1b[0m")}
	var ue *client.UserError
	if err := client.RunRootApplyScript(ctx, h, trEsc, plan, false); !errors.As(err, &ue) || ue.Code != "root_step_failed" || strings.ContainsRune(ue.Msg, 0x1b) {
		t.Fatalf("RunRootApplyScript(escaped err) = %v, want cleaned root_step_failed", err)
	}
	if err := client.RunRootScript(ctx, h, trEsc, "true", false); !errors.As(err, &ue) || ue.Code != "root_step_failed" || strings.ContainsRune(ue.Msg, 0x1b) {
		t.Fatalf("RunRootScript(escaped err) = %v, want cleaned root_step_failed", err)
	}
	sshTr := &client.SSH{Host: h, Store: st}
	if err := client.RunRootApplyScript(cctx, h, sshTr, plan, true); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunRootApplyScript(interactive, cancelled) = %v, want context.Canceled", err)
	}
	if err := client.RunRootScript(cctx, h, sshTr, "true", true); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunRootScript(interactive, cancelled) = %v, want context.Canceled", err)
	}
}

func TestRootUndoTracksFailuresPreservesBookkeepingAndReturnsNonZero(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh undo execution test requires Unix shell")
	}
	root := t.TempDir()
	marker := filepath.Join(root, "ran.log")
	steps := []client.RootStepItem{
		{
			ID:      "linger",
			Command: "true",
			Undo:    "echo linger-undone >> " + client.SingleQuotePOSIX(marker),
		},
		{
			ID:      "kvm-acl",
			Command: "true",
			Undo:    "false\necho should-not-run >> " + client.SingleQuotePOSIX(marker),
		},
	}
	applyScript, _, _, err := client.BuildRootScript("me", steps)
	if err != nil {
		t.Fatalf("BuildRootScript: %v", err)
	}
	rewrite := func(sc string) string {
		sc = strings.ReplaceAll(sc, "/var/lib/"+brand.Name, filepath.Join(root, brand.Name))
		sc = strings.ReplaceAll(sc, "install -d -m 0755 -o root -g root", "install -d -m 0755")
		sc = strings.ReplaceAll(sc, "chown root:root ", "true ")
		return sc
	}
	applyCmd := exec.Command("sh")
	applyCmd.Stdin = strings.NewReader(rewrite(applyScript))
	if out, err := applyCmd.CombinedOutput(); err != nil {
		t.Fatalf("apply failed: %v\n%s", err, out)
	}

	stateDir := filepath.Join(root, brand.Name, "root-steps", "me")
	undoBytes, err := os.ReadFile(filepath.Join(stateDir, "undo.sh"))
	if err != nil {
		t.Fatal(err)
	}
	undoCmd := exec.Command("sh")
	undoCmd.Stdin = strings.NewReader(string(undoBytes))
	if err := undoCmd.Run(); err == nil {
		t.Fatal("undo.sh exited 0 despite failing undo step")
	}
	// Earlier step must still have run, failing step's second line must NOT have run.
	gotLog, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("marker log missing: %v", err)
	}
	if !strings.Contains(string(gotLog), "linger-undone") {
		t.Errorf("second undo step did not run after earlier failure; log=%q", string(gotLog))
	}
	if strings.Contains(string(gotLog), "should-not-run") {
		t.Errorf("multi-line undo step continued past failed line; log=%q", string(gotLog))
	}
	// Bookkeeping must remain intact so the user can retry.
	for _, keep := range []string{"undo.sh", "applied.json"} {
		if _, err := os.Stat(filepath.Join(stateDir, keep)); err != nil {
			t.Errorf("failed undo deleted %s: %v", keep, err)
		}
	}
}

func TestUsernsAppArmorUndoUnloadsBeforeRemovingProfileFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh AppArmor undo test requires Unix shell")
	}
	p := api.CapProbe{
		OS: "linux", Arch: "amd64", Kernel: "6.8.0-45-generic", User: "dev",
		Bwrap: true, LandlockABI: 4, Seccomp: true,
		UserNS: false, UserNSRestricted: true,
	}
	plan := client.PlanRootSteps(p, api.RuntimeStatus{})
	if len(plan.Steps) != 1 || plan.Steps[0].ID != "userns-apparmor" {
		t.Fatalf("unexpected plan: %+v", plan.Steps)
	}

	runCase := func(t *testing.T, failUnload bool) (profileExistsAfter bool, exitErr error, unloadedSawFile bool) {
		t.Helper()
		root := t.TempDir()
		profilePath := filepath.Join(root, "bwrap-userns-restrict")
		if err := os.WriteFile(profilePath, []byte("profile test {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		logFile := filepath.Join(root, "unload.log")
		binDir := filepath.Join(root, "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		shim := "#!/bin/sh\n" +
			`if [ "$1" = "-R" ] && [ -f "$2" ]; then echo SAW_FILE >> ` + client.SingleQuotePOSIX(logFile) + `; fi` + "\n"
		if failUnload {
			shim += "exit 1\n"
		} else {
			shim += "exit 0\n"
		}
		if err := os.WriteFile(filepath.Join(binDir, "apparmor_parser"), []byte(shim), 0o755); err != nil {
			t.Fatal(err)
		}
		sc := strings.ReplaceAll(plan.UndoScript, "/etc/apparmor.d/bwrap-userns-restrict", profilePath)
		sc = strings.ReplaceAll(sc, "/var/lib/"+brand.Name, filepath.Join(root, brand.Name))
		cmd := exec.Command("sh")
		cmd.Env = append(os.Environ(), "PATH="+binDir+":"+os.Getenv("PATH"))
		cmd.Stdin = strings.NewReader(sc)
		exitErr = cmd.Run()
		_, statErr := os.Stat(profilePath)
		profileExistsAfter = statErr == nil
		b, _ := os.ReadFile(logFile)
		unloadedSawFile = strings.Contains(string(b), "SAW_FILE")
		return profileExistsAfter, exitErr, unloadedSawFile
	}

	t.Run("success unloads while file exists then deletes", func(t *testing.T) {
		exists, err, sawFile := runCase(t, false)
		if err != nil {
			t.Fatalf("undo failed: %v", err)
		}
		if !sawFile {
			t.Fatal("apparmor_parser -R did not see profile file on disk")
		}
		if exists {
			t.Fatal("profile file still exists after successful unload")
		}
	})

	t.Run("unload failure preserves profile file and fails undo", func(t *testing.T) {
		exists, err, sawFile := runCase(t, true)
		if err == nil {
			t.Fatal("undo succeeded despite apparmor_parser -R failure")
		}
		if !sawFile {
			t.Fatal("apparmor_parser -R was not called while file existed")
		}
		if !exists {
			t.Fatal("profile file was removed despite apparmor_parser -R failure")
		}
	})
}

func TestRecordRootStepsFailsClosedOnCorruptRecord(t *testing.T) {
	st := client.NewStore(client.Roots{
		ConfigDir: filepath.Join(t.TempDir(), "cfg"),
		StateDir:  filepath.Join(t.TempDir(), "state"),
		CacheDir:  filepath.Join(t.TempDir(), "cache"),
	})
	p := st.RootStepsPath("box")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	corrupt := []byte("{not valid json")
	if err := os.WriteFile(p, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	err := st.RecordRootSteps(client.RootStepRecord{Host: "box", User: "me", Steps: []string{"linger"}})
	if err == nil {
		t.Fatal("RecordRootSteps overwrote corrupt root-steps record instead of returning an error")
	}
	got, rerr := os.ReadFile(p)
	if rerr != nil || string(got) != string(corrupt) {
		t.Fatalf("corrupt record was modified: got=%q err=%v", string(got), rerr)
	}
}

func TestAgentLoginFileSymlinkNotProbed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink probe test requires Unix shell")
	}
	home := t.TempDir()
	outside := filepath.Join(t.TempDir(), "real.json")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	cred := filepath.Join(home, ".claude", ".credentials.json")
	if err := os.MkdirAll(filepath.Dir(cred), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, cred); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	tr := &homeShellTransport{home: home}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	found, err := client.ProbeAgentLoginFiles(ctx, tr)
	if err != nil {
		t.Fatalf("ProbeAgentLoginFiles: %v", err)
	}
	if slices.Contains(found, "~/.claude/.credentials.json") {
		t.Fatalf("ProbeAgentLoginFiles reported symlinked login file: %v", found)
	}
}

func TestWriteRootScriptFileSanitisesDots(t *testing.T) {
	dir := t.TempDir()
	p1, _, err := client.WriteRootStepScript(dir, "..", "#!/bin/sh\ntrue\n")
	if err != nil {
		t.Fatalf("WriteRootStepScript: %v", err)
	}
	p2, _, err := client.WriteRootUndoScript(dir, "..", "#!/bin/sh\ntrue\n")
	if err != nil {
		t.Fatalf("WriteRootUndoScript: %v", err)
	}
	if filepath.Base(p1) != brand.Name+"-root-host.sh" {
		t.Errorf("step script = %q", p1)
	}
	if filepath.Base(p2) != brand.Name+"-root-undo-host.sh" {
		t.Errorf("undo script = %q", p2)
	}
}

func TestHostsEqualNormalisesNestedNilAndEmptyCollections(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	a := client.Host{
		Name: "box",
		SSH:  "box.example",
		Place: &client.HostPlace{
			Features:  nil,
			Mandatory: nil,
		},
		Sandbox: &client.HostSandbox{
			Mounts:  nil,
			Secrets: nil,
			SSHKeys: nil,
			Include: nil,
			Keep:    nil,
			CopyIn:  nil,
			Caches:  nil,
			Env:     nil,
		},
		Network: &client.PolicyNetwork{
			Allow:      nil,
			Deny:       nil,
			Push:       nil,
			ModelTools: nil,
		},
		Lock: &client.LockSettings{
			Deny: nil,
			Network: &client.LockNetworkSettings{
				Deny: nil,
			},
		},
		Prepared: &client.HostPrepared{Level: api.LevelMicroVM, PreparedAt: now},
	}
	b := client.Host{
		Name: "box",
		SSH:  "box.example",
		Place: &client.HostPlace{
			Features:  []string{},
			Mandatory: []string{},
		},
		Sandbox: &client.HostSandbox{
			Mounts:  []string{},
			Secrets: []string{},
			SSHKeys: []string{},
			Include: []string{},
			Keep:    []string{},
			CopyIn:  []string{},
			Caches:  []string{},
			Env:     map[string]string{},
		},
		Network: &client.PolicyNetwork{
			Allow:      []string{},
			Deny:       []string{},
			Push:       []string{},
			ModelTools: map[string][]string{},
		},
		Lock: &client.LockSettings{
			Deny: []string{},
			Network: &client.LockNetworkSettings{
				Deny: []string{},
			},
		},
		Prepared: &client.HostPrepared{Level: api.LevelMicroVM, PreparedAt: now.Local()},
	}
	if !client.HostsEqual(a, b) {
		t.Fatal("HostsEqual returned false when only nested nil vs empty slices/maps differed")
	}

	b.Network.Allow = []string{"example.com"}
	if client.HostsEqual(a, b) {
		t.Fatal("HostsEqual returned true despite differing nested Network.Allow")
	}
}
