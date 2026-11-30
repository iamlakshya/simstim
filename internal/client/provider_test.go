package client

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/schema"
)

func TestRunProvider(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test scripts are POSIX shell; on Windows a provider is a .cmd or .exe")
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "provider.sh")
	// The script echoes its action and the job it received on stdin.
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf '{\"action\":\"%s\",\"job\":' \"$1\"; cat; printf '}'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	h := Host{Name: "box", SSH: "box.example", Labels: map[string]string{"provider": "test"}, Provider: &Provider{Script: script}}
	out, err := RunProvider(context.Background(), h, "status")
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Action string          `json:"action"`
		Job    json.RawMessage `json:"job"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("bad output %q: %v", out, err)
	}
	if err := schema.Validate("provider_job", got.Job); err != nil {
		t.Fatalf("provider job failed schema validation: %v\n%s", err, got.Job)
	}
	var job schema.ProviderJob
	if err := json.Unmarshal(got.Job, &job); err != nil {
		t.Fatalf("decode job: %v", err)
	}
	if got.Action != "status" || job.V != schema.Version || job.Action != "status" || job.Host.Name != "box" || job.Host.SSH != "box.example" || job.Host.Labels["provider"] != "test" {
		t.Fatalf("got action=%q job=%+v", got.Action, job)
	}

	// Without labels, the job still carries "v": 1, omits "labels" instead of
	// writing null, and validates against provider_job.
	noLabels := Host{Name: "bare", SSH: "bare.example", Provider: &Provider{Script: script}}
	out, err = RunProvider(context.Background(), noLabels, "start")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("bad output without labels %q: %v", out, err)
	}
	if strings.Contains(string(got.Job), `"labels"`) {
		t.Errorf("provider job without labels should omit labels, got %s", got.Job)
	}
	if err := schema.Validate("provider_job", got.Job); err != nil {
		t.Errorf("provider job without labels failed schema validation: %v\n%s", err, got.Job)
	}

	failing := filepath.Join(dir, "my fail.sh")
	_ = os.WriteFile(failing, []byte("#!/bin/sh\necho 'no credentials' >&2\nexit 3\n"), 0o755)
	h.Provider.Script = failing
	_, err = RunProvider(context.Background(), h, "start")
	if err == nil || !strings.Contains(err.Error(), "no credentials") {
		t.Fatalf("want the script's stderr in the error, got %v", err)
	}
	var ue *UserError
	if want := "Run '" + failing + "' start by hand to see what fails."; !errors.As(err, &ue) || ue.Hint != want {
		t.Errorf("hint = %v, want %q", err, want)
	}
}

// A hint that repeats an SSH target or a script's path quotes it, and keeps
// a leading dash from reading as an option.
func TestHintsQuoteTargetsAndPaths(t *testing.T) {
	for in, want := range map[string]string{
		"box": "ssh box", "dev@203.0.113.10": "ssh dev@203.0.113.10", "dev@x;y": "ssh 'dev@x;y'",
		"my host": "ssh 'my host'", "-oProxyCommand=sh": "ssh -- -oProxyCommand=sh", "-o x": "ssh -- '-o x'",
	} {
		if got := SSHCommand(in); got != want {
			t.Errorf("SSHCommand(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"/opt/p.sh": "/opt/p.sh", "/my dir/p.sh": "'/my dir/p.sh'", "-p.sh": "./-p.sh", "a;b": "'a;b'"} {
		if got := pathWord(in); got != want {
			t.Errorf("pathWord(%q) = %q, want %q", in, got, want)
		}
	}
	s := &SSH{Host: Host{Name: "box", SSH: "dev@x;y"}}
	if got := s.ReachHint(); got != "ssh 'dev@x;y' (check that this works first)" {
		t.Errorf("ReachHint = %q", got)
	}
	err := sshError(Host{Name: "box", SSH: "-oProxyCommand=sh"}, exitErr255(t), "Permission denied")
	var ue *UserError
	if !errors.As(err, &ue) || ue.Hint != "ssh -- -oProxyCommand=sh (check that this works first)" {
		t.Errorf("sshError = %v", err)
	}
}

// exitErr255 is the error of a process that exited with 255, as ssh does
// when it cannot reach a host.
func exitErr255(t *testing.T) error {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the test runs sh")
	}
	err := exec.Command("sh", "-c", "exit 255").Run()
	if err == nil {
		t.Fatal("sh exited with 0")
	}
	return err
}

// TestDialHonoursWithoutWakeForProviderScript checks that Dial with
// WithoutWake never invokes a provider script even when WakeOnAttach is set
// (isolation spec 14.10.2), while a normal Dial does invoke it.
func TestDialHonoursWithoutWakeForProviderScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test scripts are POSIX shell")
	}
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "cfg"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fakeSSH := filepath.Join(binDir, "ssh")
	fakeSSHScript := "#!/bin/sh\nfor a in \"$@\"; do\n  if [ \"$a\" = \"-G\" ]; then\n    printf 'hostname 127.0.0.1\\nport 22\\n'\n    exit 0\n  fi\ndone\necho 'ssh: connect to host box port 22: Connection refused' >&2\nexit 255\n"
	if err := os.WriteFile(fakeSSH, []byte(fakeSSHScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	marker := filepath.Join(dir, "woke")
	providerScript := filepath.Join(dir, "provider.sh")
	scriptBody := "#!/bin/sh\necho \"$1\" > '" + marker + "'\necho 'provider woke test' >&2\nexit 1\n"
	if err := os.WriteFile(providerScript, []byte(scriptBody), 0o755); err != nil {
		t.Fatal(err)
	}

	h := Host{
		Name:     "sleepy",
		SSH:      "sleepy.example",
		Provider: &Provider{Script: providerScript, WakeOnAttach: true},
	}

	// WithoutWake must NOT call the provider script.
	_, err := Dial(WithoutWake(context.Background()), h, false)
	if err == nil {
		t.Fatal("Dial(WithoutWake) succeeded, want unreachable error")
	}
	if _, statErr := os.Stat(marker); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("provider script was invoked despite WithoutWake (stat err=%v)", statErr)
	}

	// Normal Dial DOES call the provider script with "start".
	_, err = Dial(context.Background(), h, false)
	if err == nil || !strings.Contains(err.Error(), "provider woke test") {
		t.Fatalf("Dial(normal) err = %v, want provider script error", err)
	}
	got, rerr := os.ReadFile(marker)
	if rerr != nil || strings.TrimSpace(string(got)) != "start" {
		t.Fatalf("provider marker = %q (err=%v), want 'start'", string(got), rerr)
	}
}
