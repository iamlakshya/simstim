package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/provider"
	"github.com/iamlakshya/simstim/internal/schema"
)

// validateHostAddCreateRekeySchemas runs real CLI invocations of `host add`,
// `host create` and `host rekey` with `--json` and validates their stdout and
// stderr against the registered Draft 2020-12 schemas.
func validateHostAddCreateRekeySchemas(t *testing.T) {
	t.Helper()

	t.Run("host_create", func(t *testing.T) {
		withFake(t, nil)
		out, errOut, code := mainRun(t, "host", "create", "fake", "cbox", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("host create --json: exit %d, stderr %q, stdout %q", code, errOut, out)
		}
		checkJSON(t, "host create --json", out, false)
		if err := schema.ValidateCLIOutput("host_create", []byte(out)); err != nil {
			t.Errorf("host create --json failed schema validation: %v\n%s", err, out)
		}
	})

	t.Run("host_add_local", func(t *testing.T) {
		m, _ := withFake(t, nil)
		cp := &captureLocalProvider{m: m}
		origCheck, origSizing, origPin, origProv := checkLocalMac, localMacSizing, ensurePinnedLima, localMacProvider
		t.Cleanup(func() {
			checkLocalMac, localMacSizing, ensurePinnedLima, localMacProvider = origCheck, origSizing, origPin, origProv
		})
		checkLocalMac = func(context.Context) error { return nil }
		localMacSizing = func(context.Context) (int, int, error) { return 4, 8, nil }
		ensurePinnedLima = func(context.Context, io.Writer) (string, error) { return "/fake/limactl", nil }
		localMacProvider = func() provider.Provider { return cp }

		out, errOut, code := mainRun(t, "host", "add", "macbox", "--local", "--yes", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("host add --local --json: exit %d, stderr %q, stdout %q", code, errOut, out)
		}
		checkJSON(t, "host add --local --json", out, false)
		if err := schema.ValidateCLIOutput("host_add", []byte(out)); err != nil {
			t.Errorf("host add --local --json failed schema validation: %v\n%s", err, out)
		}
	})

	t.Run("host_rekey", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("real OpenSSH test requires POSIX ssh")
		}
		out, errOut, code := runRekeyJSONFixture(t, true)
		if code != 0 || errOut != "" {
			t.Fatalf("host rekey --json: exit %d, stderr %q, stdout %q", code, errOut, out)
		}
		checkJSON(t, "host rekey --json", out, false)
		if err := schema.ValidateCLIOutput("host_rekey", []byte(out)); err != nil {
			t.Errorf("host rekey --json failed schema validation: %v\n%s", err, out)
		}
	})
}

func runRekeyJSONFixture(t *testing.T, withConfirm bool) (out, errOut string, code int) {
	t.Helper()
	hosttest.New(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}

	sig1, fp1 := makeSigner(t)
	sig2, fp2 := makeSigner(t)
	port1 := startMiniSSH(t, sig1)
	sshCfg := filepath.Join(t.TempDir(), "ssh.config")
	writeSSHCfg := func(port int) {
		body := fmt.Sprintf("Host rekeybox\n  HostName 127.0.0.1\n  Port %d\n  User testuser\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n", port)
		if err := os.WriteFile(sshCfg, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeSSHCfg(port1)

	ctx := context.Background()
	h := client.Host{Name: "box", SSH: "rekeybox", SSHConfig: sshCfg, Trusted: true}
	if err := client.SaveHost(ctx, h); err != nil {
		t.Fatal(err)
	}
	if _, err := client.PinHostKey(ctx, h, client.PinOptions{HostKey: fp1}); err != nil {
		t.Fatalf("initial PinHostKey: %v", err)
	}

	port2 := startMiniSSH(t, sig2)
	writeSSHCfg(port2)

	args := []string{"host", "rekey", "box", "--json"}
	if withConfirm {
		args = append(args, "--host-key", fp2, "--confirm", "box")
	}
	return mainRun(t, args...)
}

func assertJSONNeedsAnswer(t *testing.T, args []string, wantFlag string) {
	t.Helper()
	out, errOut, code := mainRun(t, args...)
	if code != 4 {
		t.Fatalf("%v: exit = %d, want 4 (stdout=%q, stderr=%q)", args, code, out, errOut)
	}
	if out != "" {
		t.Errorf("%v: expected empty stdout on exit 4, got %q", args, out)
	}
	if strings.Count(errOut, "\n") != 1 {
		t.Errorf("%v: expected exactly one JSON error line on stderr, got %q", args, errOut)
	}
	if err := schema.Validate("error", []byte(errOut)); err != nil {
		t.Errorf("%v: stderr error line failed schema validation: %v\n%s", args, err, errOut)
	}
	var line schema.ErrorLine
	if err := json.Unmarshal([]byte(errOut), &line); err != nil {
		t.Fatalf("%v: decode error line: %v", args, err)
	}
	if line.Error.Kind != "needs_answer" || line.Error.Exit != 4 {
		t.Errorf("%v: error = %+v, want kind=needs_answer exit=4", args, line.Error)
	}
	if !strings.Contains(line.Error.Try, wantFlag) {
		t.Errorf("%v: error.try = %q, want %q", args, line.Error.Try, wantFlag)
	}
}

func TestHostMutationJSONAsksNothing(t *testing.T) {
	t.Run("host set trusted=true without --confirm", func(t *testing.T) {
		newTestHost(t)
		assertJSONNeedsAnswer(t, []string{"host", "set", "box", "trusted=true", "--json"}, "--confirm box")
	})

	t.Run("host rm --destroy without --confirm", func(t *testing.T) {
		newTestHost(t)
		assertJSONNeedsAnswer(t, []string{"host", "rm", "box", "--destroy", "--json"}, "--confirm box")
	})

	t.Run("host rm --purge without --confirm", func(t *testing.T) {
		newTestHost(t)
		assertJSONNeedsAnswer(t, []string{"host", "rm", "box", "--purge", "--json"}, "--confirm box")
	})

	t.Run("host rekey without --confirm", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("real OpenSSH test requires POSIX ssh")
		}
		out, errOut, code := runRekeyJSONFixture(t, false)
		if code != 4 || out != "" || strings.Count(errOut, "\n") != 1 {
			t.Fatalf("host rekey --json without --confirm: exit %d, stdout %q, stderr %q", code, out, errOut)
		}
		if err := schema.Validate("error", []byte(errOut)); err != nil {
			t.Fatalf("stderr failed error schema: %v\n%s", err, errOut)
		}
		var line schema.ErrorLine
		if err := json.Unmarshal([]byte(errOut), &line); err != nil {
			t.Fatal(err)
		}
		if line.Error.Kind != "needs_answer" || !strings.Contains(line.Error.Try, "--confirm box") {
			t.Errorf("error = %+v", line.Error)
		}
	})

	t.Run("host add unknown key without --yes or --host-key", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("real OpenSSH test requires POSIX ssh")
		}
		hosttest.New(t)
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		home := t.TempDir()
		t.Setenv("HOME", home)
		if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
			t.Fatal(err)
		}
		sig, _ := makeSigner(t)
		port := startMiniSSH(t, sig)
		sshCfg := filepath.Join(t.TempDir(), "ssh.config")
		body := fmt.Sprintf("Host freshbox\n  HostName 127.0.0.1\n  Port %d\n  User testuser\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n", port)
		if err := os.WriteFile(sshCfg, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		assertJSONNeedsAnswer(t, []string{"host", "add", "fresh", "freshbox", "--ssh-config", sshCfg, "--json"}, "--host-key")
	})
}

func TestHostAddAndCreateJSON(t *testing.T) {
	t.Run("host create --json with sandbox prepare and bare memory warning", func(t *testing.T) {
		_, tr := withFake(t, nil)
		tr.Features = []string{"sandbox", api.FeaturePrepare}
		tr.Answers = map[string]any{
			"sandbox.probe": api.CapProbe{
				OS: "linux", Arch: "amd64", Kernel: "6.12.0",
				Systemd: 257, CgroupV2: true, User: "me", UserManager: true, Linger: true,
				MemTotal: 16 << 30, MemForSessions: 12 << 30,
				Walls: []api.WallProbe{{Driver: "bwrap", Level: api.LevelProcess, OK: true}},
			},
			"sandbox.prepare": api.PrepareResult{
				Level: api.LevelProcess, Driver: "bwrap", BootMS: 120,
				Arch: "amd64", MemTotal: 16 << 30,
			},
		}

		out, errOut, code := mainRun(t, "host", "create", "fake", "devvm", "--memory", "8", "--json")
		if code != 0 {
			t.Fatalf("host create --json: exit %d, stderr %q, stdout %q", code, errOut, out)
		}
		checkJSON(t, "host create --json", out, false)
		if err := schema.ValidateCLIOutput("host_create", []byte(out)); err != nil {
			t.Fatalf("host create --json schema error: %v\n%s", err, out)
		}
		// Bare --memory emits a single JSON warning line on stderr and nothing else.
		warnLines := strings.Split(strings.TrimSpace(errOut), "\n")
		if len(warnLines) != 1 || schema.Validate("warning", []byte(warnLines[0])) != nil {
			t.Errorf("expected one JSON warning on stderr, got %q", errOut)
		}
		var got schema.HostCreateResult
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatal(err)
		}
		if got.Host != "devvm" || got.Provider != "fake" || got.ID != "fake-devvm" || got.WallFloor != api.LevelProcess || got.Prepared == nil {
			t.Errorf("host create decoded = %+v", got)
		}
	})

	t.Run("host add --local --json fields", func(t *testing.T) {
		m, _ := withFake(t, nil)
		cp := &captureLocalProvider{m: m}
		origCheck, origSizing, origPin, origProv := checkLocalMac, localMacSizing, ensurePinnedLima, localMacProvider
		t.Cleanup(func() {
			checkLocalMac, localMacSizing, ensurePinnedLima, localMacProvider = origCheck, origSizing, origPin, origProv
		})
		checkLocalMac = func(context.Context) error { return nil }
		localMacSizing = func(context.Context) (int, int, error) { return 4, 8, nil }
		ensurePinnedLima = func(context.Context, io.Writer) (string, error) { return "/fake/limactl", nil }
		localMacProvider = func() provider.Provider { return cp }

		out, errOut, code := mainRun(t, "host", "add", "this-mac", "--local", "--label", "env=local", "--yes", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("host add --local --json: exit %d, stderr %q, stdout %q", code, errOut, out)
		}
		checkJSON(t, "host add --local --json", out, false)
		if err := schema.ValidateCLIOutput("host_add", []byte(out)); err != nil {
			t.Fatalf("host add schema error: %v\n%s", err, out)
		}
		var got schema.HostAddResult
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatal(err)
		}
		if got.Host != "this-mac" || !got.Local || !got.Trusted || got.Labels["env"] != "local" || got.Machine == nil {
			t.Errorf("host add decoded = %+v", got)
		}
	})

	t.Run("host create --json reports printed root-step script and preserves raw host strings", func(t *testing.T) {
		tmp := t.TempDir()
		t.Chdir(tmp)
		_, tr := withFake(t, nil)
		tr.Features = []string{"sandbox", api.FeaturePrepare}
		rawDetail := "on\x1b[31m!"
		rawPath := "/bin/claude\x1b[0m"
		rawLogin := "key\u202e"
		tr.Answers = map[string]any{
			"setup": api.SetupResult{
				Steps: []api.Check{{Name: "linger", OK: true, Detail: rawDetail}},
			},
			"sandbox.probe": api.CapProbe{
				OS: "linux", Arch: "amd64", Kernel: "6.12.0",
				User: "me", UserManager: true, Linger: true, HasSetfacl: true,
				Sudo: true, SudoPasswordless: true,
				KVM:   api.KVM{Present: true, Usable: false, Mode: "crw-rw----", Group: "kvm"},
				Bwrap: true, BwrapVersion: "0.11.0", LandlockABI: 6, Seccomp: true, UserNS: true,
				Walls: []api.WallProbe{
					{Driver: "chv", Level: api.LevelMicroVM, OK: false, Facts: map[string]string{"kvm": "present", "kvm_usable": "false"}},
					{Driver: "process", Level: api.LevelProcess, Version: "0.11.0", OK: true},
				},
			},
			"sandbox.prepare": api.PrepareResult{
				Level: api.LevelProcess, Driver: "process", BootMS: 110, Arch: "amd64",
			},
		}
		tr.Agents = []api.AgentCheck{
			{Kind: "claude", Installed: true, Path: rawPath, Login: api.LoginYes, LoginHow: rawLogin},
		}

		out, errOut, code := mainRun(t, "host", "create", "fake", "labvm", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("host create --json: exit %d, stderr %q, stdout %q", code, errOut, out)
		}
		checkJSON(t, "host create --json root-step", out, false)
		if err := schema.ValidateCLIOutput("host_create", []byte(out)); err != nil {
			t.Fatalf("host create --json schema error: %v\n%s", err, out)
		}
		if strings.ContainsRune(out, '\x1b') || strings.ContainsRune(out, '\u202e') {
			t.Errorf("host create --json leaked unescaped control/bidi bytes: %q", out)
		}
		var got schema.HostCreateResult
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatal(err)
		}
		wantScript := filepath.Join(tmp, brand.Name+"-root-labvm.sh")
		if got.RootStep != "print" || got.RootStepScript != wantScript {
			t.Errorf("root_step = (%q, %q), want (\"print\", %q)", got.RootStep, got.RootStepScript, wantScript)
		}
		fi, err := os.Stat(got.RootStepScript)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("root-step script stat = %v (err=%v), want 0600", fi, err)
		}
		if len(got.Steps) != 1 || got.Steps[0].Detail != rawDetail {
			t.Errorf("steps = %+v, want raw Detail %q preserved", got.Steps, rawDetail)
		}
		if len(got.Agents) != 1 || got.Agents[0].Path != rawPath || got.Agents[0].LoginHow != rawLogin {
			t.Errorf("agents = %+v, want raw Path %q and LoginHow %q preserved", got.Agents, rawPath, rawLogin)
		}
	})

	t.Run("host add --json over non-local SSH", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			// The fake SSH host is this machine, and the build has host
			// helpers only for Linux.
			t.Skip("host add installs a helper for this machine, which exists only for Linux")
		}
		newTestHost(t)
		out, errOut, code := mainRun(t, "host", "add", "sshbox", "box", "--yes", "--no-sandbox", "--label", "role=build", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("host add ssh --json: exit %d, stderr %q, stdout %q", code, errOut, out)
		}
		checkJSON(t, "host add ssh --json", out, false)
		if err := schema.ValidateCLIOutput("host_add", []byte(out)); err != nil {
			t.Fatalf("host add ssh --json schema error: %v\n%s", err, out)
		}
		var got schema.HostAddResult
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatal(err)
		}
		if got.Host != "sshbox" || got.SSH != "box" || got.Local || got.HostKey == "" || got.HostKeySource == "" || got.Labels["role"] != "build" {
			t.Errorf("host add ssh decoded = %+v", got)
		}
	})

	t.Run("applyIdleWithOut keeps raw idle_stop while cleaning human line", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		rawIdle := "powers off\x1b[31m after 30m"
		client.RegisterProvider("rawidle", func(client.Host) (client.Lifecycle, error) {
			return rawIdleLifecycle{out: rawIdle}, nil
		})
		h := client.Host{Name: "rawbox", Machine: &client.Machine{Provider: "rawidle", ID: "raw-1", IdleStop: "30m"}}
		var human strings.Builder
		got, err := applyIdleWithOut(context.Background(), &human, h)
		if err != nil {
			t.Fatalf("applyIdleWithOut: %v", err)
		}
		if got != rawIdle {
			t.Errorf("applyIdleWithOut returned %q, want raw %q", got, rawIdle)
		}
		if strings.ContainsRune(human.String(), '\x1b') {
			t.Errorf("human output leaked escape byte: %q", human.String())
		}
	})
}

type rawIdleLifecycle struct{ out string }

func (rawIdleLifecycle) Start(context.Context) error            { return nil }
func (rawIdleLifecycle) Stop(context.Context) error             { return nil }
func (rawIdleLifecycle) Status(context.Context) (string, error) { return client.MachineRunning, nil }
func (rawIdleLifecycle) Destroy(context.Context) error          { return nil }
func (r rawIdleLifecycle) Transport(context.Context, bool) (client.Transport, error) {
	return rawIdleTransport(r), nil
}

type rawIdleTransport struct{ out string }

func (rawIdleTransport) Start(context.Context, string) (client.Proc, error) {
	return nil, fmt.Errorf("unused")
}
func (r rawIdleTransport) Run(context.Context, string, io.Reader) ([]byte, error) {
	return []byte(r.out + "\n"), nil
}
func (rawIdleTransport) ReachHint() string { return "raw idle test" }

func TestHostSetStartStopAndRmJSON(t *testing.T) {
	t.Run("host set --json local and drain", func(t *testing.T) {
		newTestHost(t)
		out, errOut, code := mainRun(t, "host", "set", "box", "trusted=true", "--confirm", "box", "label.env=prod", "idle=2h", "drain=reboot", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("host set --json: exit %d, stderr %q, stdout %q", code, errOut, out)
		}
		checkJSON(t, "host set --json", out, false)
		if err := schema.ValidateCLIOutput("host_set", []byte(out)); err != nil {
			t.Fatalf("host set schema error: %v\n%s", err, out)
		}
		var got schema.HostSetResult
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatal(err)
		}
		if got.Host != "box" || !got.Trusted || got.IdleStop != "2h" || got.Labels["env"] != "prod" || len(got.Changes) != 4 {
			t.Errorf("host set decoded = %+v", got)
		}
		if got.Drain == nil || !got.Drain.Draining || got.Drain.Reason != "reboot" {
			t.Errorf("host set drain = %+v", got.Drain)
		}

		// Clear label and drain; verify no null for removed labels.
		out, errOut, code = mainRun(t, "host", "set", "box", "label.env=", "drain=off", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("host set clear --json: exit %d, stderr %q, stdout %q", code, errOut, out)
		}
		checkJSON(t, "host set clear --json", out, false)
		if err := schema.ValidateCLIOutput("host_set", []byte(out)); err != nil {
			t.Fatalf("host set clear schema error: %v\n%s", err, out)
		}
		var cleared schema.HostSetResult
		if err := json.Unmarshal([]byte(out), &cleared); err != nil {
			t.Fatal(err)
		}
		if len(cleared.Changes) != 2 || !cleared.Changes[0].Removed || cleared.Changes[0].Old != "prod" || cleared.Drain == nil || cleared.Drain.Draining {
			t.Errorf("host set clear decoded = %+v", cleared)
		}
	})

	t.Run("host start and stop --json for machine and provider script", func(t *testing.T) {
		th := newTestHost(t)
		for _, tc := range []struct {
			action, schemaName, wantState string
		}{
			{"start", "host_start", client.MachineRunning},
			{"stop", "host_stop", client.MachineStopped},
		} {
			out, errOut, code := mainRun(t, "host", tc.action, "box", "--json")
			if code != 0 || errOut != "" {
				t.Fatalf("host %s box --json: exit %d, stderr %q, stdout %q", tc.action, code, errOut, out)
			}
			checkJSON(t, "host "+tc.action+" box --json", out, false)
			if err := schema.ValidateCLIOutput(tc.schemaName, []byte(out)); err != nil {
				t.Fatalf("host %s box --json schema: %v\n%s", tc.action, err, out)
			}
			var obj map[string]any
			if err := json.Unmarshal([]byte(out), &obj); err != nil {
				t.Fatal(err)
			}
			if obj["host"] != "box" || obj["action"] != tc.action || obj["state"] != tc.wantState || obj["provider"] != "hosttest" {
				t.Errorf("host %s box = %+v", tc.action, obj)
			}
		}

		script := th.h.Script("provider", `echo "ok-$1"`)
		if err := saveHost(context.Background(), client.Host{Name: "plain", SSH: "box", Provider: &client.Provider{Script: script}}); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			action, schemaName string
		}{
			{"start", "host_start"},
			{"stop", "host_stop"},
		} {
			out, errOut, code := mainRun(t, "host", tc.action, "plain", "--json")
			if code != 0 || errOut != "" {
				t.Fatalf("host %s plain --json: exit %d, stderr %q, stdout %q", tc.action, code, errOut, out)
			}
			checkJSON(t, "host "+tc.action+" plain --json", out, false)
			if err := schema.ValidateCLIOutput(tc.schemaName, []byte(out)); err != nil {
				t.Fatalf("host %s plain --json schema: %v\n%s", tc.action, err, out)
			}
			var obj map[string]any
			if err := json.Unmarshal([]byte(out), &obj); err != nil {
				t.Fatal(err)
			}
			if obj["host"] != "plain" || obj["action"] != tc.action || obj["output"] != "ok-"+tc.action {
				t.Errorf("host %s plain = %+v", tc.action, obj)
			}
		}
	})

	t.Run("host rm --json forget, destroy and purge", func(t *testing.T) {
		// Forget a created host (machine kept).
		m, _ := withFake(t, nil)
		ctx := context.Background()
		if err := saveHost(ctx, client.Host{
			Name:    "forgetme",
			Machine: &client.Machine{Provider: "fake", ID: "fake-forgetme"},
			Secrets: []string{"API_KEY"},
		}); err != nil {
			t.Fatal(err)
		}
		out, errOut, code := mainRun(t, "host", "rm", "forgetme", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("host rm forget --json: exit %d, stderr %q, stdout %q", code, errOut, out)
		}
		checkJSON(t, "host rm forget --json", out, false)
		if err := schema.ValidateCLIOutput("host_rm", []byte(out)); err != nil {
			t.Fatalf("host rm forget schema: %v\n%s", err, out)
		}
		var fgot schema.HostRmResult
		if err := json.Unmarshal([]byte(out), &fgot); err != nil {
			t.Fatal(err)
		}
		if fgot.Action != "forgot" || !fgot.Forgot || !fgot.MachineKept || fgot.Provider != "fake" || !slices.Equal(fgot.RotateSecrets, []string{"API_KEY"}) {
			t.Errorf("host rm forget = %+v", fgot)
		}

		// Destroy a created host.
		if err := saveHost(ctx, client.Host{
			Name:    "destroyme",
			Machine: &client.Machine{Provider: "fake", ID: "fake-destroyme"},
		}); err != nil {
			t.Fatal(err)
		}
		out, errOut, code = mainRun(t, "host", "rm", "destroyme", "--destroy", "--confirm", "destroyme", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("host rm --destroy --json: exit %d, stderr %q, stdout %q", code, errOut, out)
		}
		checkJSON(t, "host rm --destroy --json", out, false)
		if err := schema.ValidateCLIOutput("host_rm", []byte(out)); err != nil {
			t.Fatalf("host rm --destroy schema: %v\n%s", err, out)
		}
		var dgot schema.HostRmResult
		if err := json.Unmarshal([]byte(out), &dgot); err != nil {
			t.Fatal(err)
		}
		if dgot.Action != "destroyed" || !dgot.Forgot || !dgot.Destroyed || !slices.Contains(m.Calls(), "destroy") {
			t.Errorf("host rm --destroy = %+v, calls=%v", dgot, m.Calls())
		}

		// Purge a host.
		_, tr := withFake(t, nil)
		tr.Features = []string{api.FeaturePurge}
		tr.Answers = map[string]any{
			api.OpHostPurge: api.PurgeResult{
				RemovedSessions: []string{"old-sess"},
				Removed:         []string{"~/.local/share/" + brand.Name},
			},
		}
		if err := saveHost(ctx, client.Host{
			Name:    "purgeme",
			Machine: &client.Machine{Provider: "fake", ID: "fake-purgeme"},
		}); err != nil {
			t.Fatal(err)
		}
		out, errOut, code = mainRun(t, "host", "rm", "purgeme", "--purge", "--confirm", "purgeme", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("host rm --purge --json: exit %d, stderr %q, stdout %q", code, errOut, out)
		}
		checkJSON(t, "host rm --purge --json", out, false)
		if err := schema.ValidateCLIOutput("host_rm", []byte(out)); err != nil {
			t.Fatalf("host rm --purge schema: %v\n%s", err, out)
		}
		var pgot schema.HostRmResult
		if err := json.Unmarshal([]byte(out), &pgot); err != nil {
			t.Fatal(err)
		}
		if pgot.Action != "purged" || !pgot.Purged || !pgot.Forgot || !slices.Equal(pgot.RemovedSessions, []string{"old-sess"}) || len(pgot.Removed) != 1 {
			t.Errorf("host rm --purge = %+v", pgot)
		}

		// Purge and destroy in one step.
		m2, tr2 := withFake(t, nil)
		tr2.Features = []string{api.FeaturePurge}
		tr2.Answers = map[string]any{
			api.OpHostPurge: api.PurgeResult{Removed: []string{"~/.local/share/" + brand.Name}},
		}
		if err := saveHost(ctx, client.Host{
			Name:    "bothme",
			Machine: &client.Machine{Provider: "fake", ID: "fake-bothme"},
		}); err != nil {
			t.Fatal(err)
		}
		out, errOut, code = mainRun(t, "host", "rm", "bothme", "--purge", "--destroy", "--confirm", "bothme", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("host rm --purge --destroy --json: exit %d, stderr %q, stdout %q", code, errOut, out)
		}
		checkJSON(t, "host rm --purge --destroy --json", out, false)
		if err := schema.ValidateCLIOutput("host_rm", []byte(out)); err != nil {
			t.Fatalf("host rm --purge --destroy schema: %v\n%s", err, out)
		}
		var bgot schema.HostRmResult
		if err := json.Unmarshal([]byte(out), &bgot); err != nil {
			t.Fatal(err)
		}
		if bgot.Action != "purged_and_destroyed" || !bgot.Purged || !bgot.Destroyed || !bgot.Forgot || !slices.Contains(m2.Calls(), "destroy") {
			t.Errorf("host rm --purge --destroy = %+v, calls=%v", bgot, m2.Calls())
		}
	})
}

func TestHostRekeyAndAlertsJSON(t *testing.T) {
	t.Run("host rekey --json resets trusted and reports fingerprints", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("real OpenSSH test requires POSIX ssh")
		}
		out, errOut, code := runRekeyJSONFixture(t, true)
		if code != 0 || errOut != "" {
			t.Fatalf("host rekey --json: exit %d, stderr %q, stdout %q", code, errOut, out)
		}
		checkJSON(t, "host rekey --json", out, false)
		if err := schema.ValidateCLIOutput("host_rekey", []byte(out)); err != nil {
			t.Fatalf("host rekey schema: %v\n%s", err, out)
		}
		var got schema.HostRekeyResult
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatal(err)
		}
		if got.Host != "box" || !got.Replaced || got.Trusted || !got.ResetTrusted || len(got.OldFingerprints) != 1 || len(got.NewFingerprints) != 1 {
			t.Errorf("host rekey decoded = %+v", got)
		}
	})

	t.Run("host alerts set, test (ok and fail), and off --json", func(t *testing.T) {
		newTestHost(t)

		// Set a passing command destination.
		out, errOut, code := mainRun(t, "host", "alerts", "set", "box", "--command", "true", "--events", "failed,oom", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("host alerts set --json: exit %d, stderr %q, stdout %q", code, errOut, out)
		}
		checkJSON(t, "host alerts set --json", out, false)
		if err := schema.ValidateCLIOutput("host_alerts_set", []byte(out)); err != nil {
			t.Fatalf("host alerts set schema: %v\n%s", err, out)
		}
		var setGot schema.HostAlertsSetResult
		if err := json.Unmarshal([]byte(out), &setGot); err != nil {
			t.Fatal(err)
		}
		if setGot.Host != "box" || setGot.Added || !setGot.Alerts.Exists || setGot.Alerts.Config == nil || !slices.Equal(setGot.Alerts.Config.Events, []string{"failed", "oom"}) {
			t.Errorf("host alerts set decoded = %+v", setGot)
		}

		// Deprecated --token-cmd with --json emits a valid JSON warning on stderr.
		h, err := client.FindHost("box")
		if err != nil {
			t.Fatal(err)
		}
		h.Trusted = true
		if err := saveHost(context.Background(), h); err != nil {
			t.Fatal(err)
		}
		out, errOut, code = mainRun(t, "host", "alerts", "set", "box", "--ntfy", "https://ntfy.example.com/t", "--token-cmd", "echo tok", "--json")
		if code != 0 {
			t.Fatalf("host alerts set --token-cmd --json: exit %d, stderr %q, stdout %q", code, errOut, out)
		}
		checkJSON(t, "host alerts set --token-cmd --json", out, false)
		if err := schema.ValidateCLIOutput("host_alerts_set", []byte(out)); err != nil {
			t.Fatalf("host alerts set --token-cmd schema: %v\n%s", err, out)
		}
		if warnLines := strings.Split(strings.TrimSpace(errOut), "\n"); len(warnLines) != 1 || schema.Validate("warning", []byte(warnLines[0])) != nil {
			t.Errorf("expected one JSON warning line on stderr, got %q", errOut)
		}

		// Restore passing command destination before testing delivery.
		if _, errOut, code = mainRun(t, "host", "alerts", "set", "box", "--command", "true", "--events", "failed,oom", "--json"); code != 0 || errOut != "" {
			t.Fatalf("host alerts set restore --json: exit %d, stderr %q", code, errOut)
		}

		// Test passing destination -> exit 0.
		out, errOut, code = mainRun(t, "host", "alerts", "test", "box", "--event", "failed", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("host alerts test ok --json: exit %d, stderr %q, stdout %q", code, errOut, out)
		}
		checkJSON(t, "host alerts test ok --json", out, false)
		if err := schema.ValidateCLIOutput("host_alerts_test", []byte(out)); err != nil {
			t.Fatalf("host alerts test ok schema: %v\n%s", err, out)
		}
		var testOK schema.HostAlertsTestResult
		if err := json.Unmarshal([]byte(out), &testOK); err != nil {
			t.Fatal(err)
		}
		if !testOK.OK || testOK.Failed != 0 || testOK.Event != "failed" || len(testOK.Results) != 1 || !testOK.Results[0].OK {
			t.Errorf("host alerts test ok = %+v", testOK)
		}

		// Replace with failing command destination and test -> exit 1 with valid JSON report on stdout and empty stderr.
		_, errOut, code = mainRun(t, "host", "alerts", "set", "box", "--command", "false", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("host alerts set false --json: exit %d, stderr %q", code, errOut)
		}
		out, errOut, code = mainRun(t, "host", "alerts", "test", "box", "--json")
		if code != 1 || errOut != "" {
			t.Fatalf("host alerts test fail --json: exit %d, want 1, stderr %q, stdout %q", code, errOut, out)
		}
		checkJSON(t, "host alerts test fail --json", out, false)
		if err := schema.ValidateCLIOutput("host_alerts_test", []byte(out)); err != nil {
			t.Fatalf("host alerts test fail schema: %v\n%s", err, out)
		}
		var testFail schema.HostAlertsTestResult
		if err := json.Unmarshal([]byte(out), &testFail); err != nil {
			t.Fatal(err)
		}
		if testFail.OK || testFail.Failed != 1 || len(testFail.Results) != 1 || testFail.Results[0].OK {
			t.Errorf("host alerts test fail = %+v", testFail)
		}

		// Turn alerts off twice: first removed=true, second removed=false.
		for i, wantRemoved := range []bool{true, false} {
			out, errOut, code = mainRun(t, "host", "alerts", "off", "box", "--json")
			if code != 0 || errOut != "" {
				t.Fatalf("host alerts off #%d --json: exit %d, stderr %q, stdout %q", i+1, code, errOut, out)
			}
			checkJSON(t, "host alerts off --json", out, false)
			if err := schema.ValidateCLIOutput("host_alerts_off", []byte(out)); err != nil {
				t.Fatalf("host alerts off schema: %v\n%s", err, out)
			}
			var offGot schema.HostAlertsOffResult
			if err := json.Unmarshal([]byte(out), &offGot); err != nil {
				t.Fatal(err)
			}
			if offGot.Host != "box" || offGot.Removed != wantRemoved {
				t.Errorf("host alerts off #%d = %+v, want removed=%v", i+1, offGot, wantRemoved)
			}
		}
	})
}
