package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

func TestRunExternalHostUpgradePropagatesStoreRootsAndPreservesTimeoutWithStderr(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fixture")
	}
	dir := t.TempDir()
	envOut := filepath.Join(dir, "child-env.txt")
	script := filepath.Join(dir, "fake-cli.sh")
	body := "#!/bin/sh\n" +
		"printf 'CFG=%s|STATE=%s|CACHE=%s|HOME=%s\\n' " +
		"\"$" + brand.Env("CONFIG_DIR") + "\" " +
		"\"$" + brand.Env("STATE_DIR") + "\" " +
		"\"$" + brand.Env("CACHE_DIR") + "\" " +
		"\"$HOME\" > " + client.ShellQuote(envOut) + "\n" +
		"exit 0\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}

	roots := client.Roots{
		ConfigDir: filepath.Join(dir, "iso-cfg"),
		StateDir:  filepath.Join(dir, "iso-state"),
		CacheDir:  filepath.Join(dir, "iso-cache"),
		HomeDir:   filepath.Join(dir, "iso-home"),
	}
	st := client.NewStore(roots)
	a := newApp(engine.Deps{Store: st}, activeLocalHooks)
	cmd := upgradeCmd()
	ios := &IOStreams{In: strings.NewReader(""), Out: io.Discard, ErrOut: io.Discard}
	attachIO(cmd, ios)
	cmd.SetContext(withApp(withIO(context.Background(), ios), a))

	if err := runExternalHostUpgrade(context.Background(), cmd, script, "box", true, 5*time.Second); err != nil {
		t.Fatalf("runExternalHostUpgrade: %v", err)
	}
	got, err := os.ReadFile(envOut)
	if err != nil {
		t.Fatal(err)
	}
	want := "CFG=" + roots.ConfigDir + "|STATE=" + roots.StateDir + "|CACHE=" + roots.CacheDir + "|HOME=" + roots.HomeDir
	if strings.TrimSpace(string(got)) != want {
		t.Fatalf("child env = %q, want %q", strings.TrimSpace(string(got)), want)
	}

	// Timeout with stderr progress text must preserve BOTH DeadlineExceeded and stderr text.
	slowNoisy := filepath.Join(dir, "slow-noisy.sh")
	if err := os.WriteFile(slowNoisy, []byte("#!/bin/sh\necho 'uploading helper...' >&2\nsleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	err = runExternalHostUpgrade(context.Background(), cmd, slowNoisy, "box", true, 150*time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout with stderr err = %v, want wrapped context.DeadlineExceeded", err)
	}
	if !strings.Contains(err.Error(), "uploading helper...") {
		t.Fatalf("timeout with stderr lost stderr progress text: %q", err.Error())
	}

	// Non-zero exit with stderr text must preserve BOTH *exec.ExitError and stderr text.
	failScript := filepath.Join(dir, "fail.sh")
	if err := os.WriteFile(failScript, []byte("#!/bin/sh\necho 'permission denied' >&2\nexit 7\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	err = runExternalHostUpgrade(context.Background(), cmd, failScript, "box", true, 5*time.Second)
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 7 {
		t.Fatalf("fail with stderr err = %v, want wrapped *exec.ExitError(7)", err)
	}
	if !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("fail with stderr lost stderr text: %q", err.Error())
	}
}

func TestMaybeUpgradeOutdatedHostsStopsOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var calls atomic.Int32
	prev := upgradeHostExec
	upgradeHostExec = func(context.Context, *cobra.Command, string, bool, string, bool) error {
		calls.Add(1)
		cancel()
		return context.Canceled
	}
	t.Cleanup(func() { upgradeHostExec = prev })

	cmd := upgradeCmd()
	ios := &IOStreams{In: strings.NewReader(""), Out: io.Discard, ErrOut: io.Discard}
	attachIO(cmd, ios)
	cmd.SetContext(withApp(withIO(ctx, ios), defaultApp()))

	statuses := []client.HostUpgradeStatus{
		{Host: "h1", Status: client.HostUpgradeOutdated},
		{Host: "h2", Status: client.HostUpgradeOutdated},
		{Host: "h3", Status: client.HostUpgradeOutdated},
	}
	failed, err := maybeUpgradeOutdatedHosts(ctx, cmd, prompts(cmd), "/bin/true", false, "0.2.0", statuses, true, true)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("execHost called %d times, want 1 (must stop on cancel)", calls.Load())
	}
	if len(failed) != 0 {
		t.Fatalf("cancelled host recorded as failed: %v", failed)
	}
	if statuses[0].Status != client.HostUpgradeOutdated {
		t.Fatalf("cancelled host status mutated to %q", statuses[0].Status)
	}
}

func TestUpgradeDryRunCleansControlCharsInBinaryPath(t *testing.T) {
	isolateUpgradeEnv(t)
	var errBuf bytes.Buffer
	cmd := upgradeCmd()
	ios := &IOStreams{In: strings.NewReader(""), Out: io.Discard, ErrOut: &errBuf}
	attachIO(cmd, ios)
	cmd.SetContext(withApp(withIO(context.Background(), ios), defaultApp()))

	dirtyPath := "/tmp/bin\x1bc/" + brand.Name
	plan := client.UpgradePlan{
		Action:         client.UpgradeActionAvailable,
		CurrentVersion: "0.1.0",
		TargetVersion:  "0.2.0",
		TargetTag:      "v0.2.0",
		BinaryPath:     dirtyPath,
	}
	if err := runUpgradeDryRun(cmd.Context(), cmd, plan, false); err != nil {
		t.Fatalf("runUpgradeDryRun: %v", err)
	}
	if strings.Contains(errBuf.String(), "\x1b") {
		t.Fatalf("runUpgradeDryRun leaked raw ESC control sequence from BinaryPath: %q", errBuf.String())
	}

	errBuf.Reset()
	plan.Action = client.UpgradeActionManagedExternally
	if err := runUpgradeDryRun(cmd.Context(), cmd, plan, false); err != nil {
		t.Fatalf("runUpgradeDryRun(homebrew): %v", err)
	}
	if strings.Contains(errBuf.String(), "\x1b") {
		t.Fatalf("runUpgradeDryRun(homebrew) leaked raw ESC control sequence: %q", errBuf.String())
	}
}

func TestUpgradeWarnsWhenProbingUpgradedBinaryFails(t *testing.T) {
	isolateUpgradeEnv(t)

	fx := newSignedReleaseFixtureWithScript(t, "#!/bin/sh\necho broken >&2\nexit 1\n")
	fx.hook(t, "0.1.3", fx.execPath)

	out, errOut, code := mainRun(t, "upgrade", "--json")
	if code != 0 {
		t.Fatalf("upgrade --json exited %d: stdout=%q stderr=%q", code, out, errOut)
	}
	if !strings.Contains(errOut, `"code":"upgrade_probe_failed"`) {
		t.Fatalf("upgrade --json missing upgrade_probe_failed warning on stderr:\n%s", errOut)
	}
}
