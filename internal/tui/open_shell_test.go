package tui

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

func TestRunPendingExecNilGuard(t *testing.T) {
	m := &Model{}
	got, err := m.runPendingExec(context.Background(), nil, nil, false)
	if got != nil || err != nil {
		t.Fatalf("runPendingExec(nil) = (%v, %v), want (nil, nil)", got, err)
	}
}

func TestFuncExecWiresStderr(t *testing.T) {
	var errBuf bytes.Buffer
	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = devNull.Close() }()

	var gotDefault, gotCustom any
	var x *funcExec
	x = &funcExec{run: func(_, out *os.File) error {
		gotDefault = x.stderr(out)
		return nil
	}}
	x.SetStdout(devNull)
	if err := x.Run(); err != nil {
		t.Fatal(err)
	}
	if gotDefault != devNull {
		t.Fatalf("default stderr = %T, want injected stdout", gotDefault)
	}

	x.SetStderr(&errBuf)
	x.run = func(_, out *os.File) error {
		gotCustom = x.stderr(out)
		return nil
	}
	if err := x.Run(); err != nil {
		t.Fatal(err)
	}
	if gotCustom != &errBuf {
		t.Fatalf("custom stderr = %T, want injected errBuf", gotCustom)
	}
}

type shellOpenerFakeBackend struct {
	*fakeBackend
	calls int
	cmd   *exec.Cmd
	err   error
}

func (b *shellOpenerFakeBackend) ShellCmd(_ context.Context, _ client.Host) (*exec.Cmd, error) {
	b.calls++
	if b.err != nil {
		return nil, b.err
	}
	return b.cmd, nil
}

func TestOpenShellDefersCommandBuildOffUpdateAndPreservesUserError(t *testing.T) {
	be := &shellOpenerFakeBackend{
		fakeBackend: newFakeBackend(),
		err: &client.UserError{
			Msg:  "host pin check failed",
			Hint: "Run host test.",
			Code: "pin_failed",
		},
	}
	m := New(context.Background(), be, Options{})
	t.Cleanup(m.Close)

	var captured tea.ExecCommand
	var capturedCb tea.ExecCallback
	m.exec = func(c tea.ExecCommand, cb tea.ExecCallback) tea.Cmd {
		captured = c
		capturedCb = cb
		return func() tea.Msg { return cb(c.Run()) }
	}

	cmd := m.openShell(&hostConn{host: client.Host{Name: "box", SSH: "dev@box"}})
	if be.calls != 0 {
		t.Fatalf("ShellCmd ran synchronously during openShell (%d calls)", be.calls)
	}
	if cmd == nil || captured == nil || capturedCb == nil {
		t.Fatal("openShell did not schedule exec command")
	}
	msg := cmd()
	if be.calls != 1 {
		t.Fatalf("ShellCmd calls after exec = %d, want 1", be.calls)
	}
	_, _ = m.Update(msg)
	hasToast(t, m, "Host pin check failed.")
	if got := m.toasts.shown[len(m.toasts.shown)-1].hint; got != "Run host test." {
		t.Fatalf("shellDoneMsg lost UserError hint: got %q", got)
	}

	// Demo backend refuses shell cleanly with a UserError.
	demo := newDemoBackend(false)
	_, err := demo.ShellCmd(context.Background(), client.Host{Name: "homelab"})
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "shell_unavailable" {
		t.Fatalf("demo ShellCmd err = %v, want shell_unavailable", err)
	}
}

func TestSettingsEditorAndRootStepRouteStderrToFuncExec(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "emit-stderr.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho stderr-from-child >&2\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VISUAL", script)
	t.Setenv("EDITOR", "")

	st := client.NewStore(client.Roots{ConfigDir: filepath.Join(dir, "cfg")})
	m := New(context.Background(), newFakeBackend(), Options{Engine: engine.New(engine.Deps{Store: st})})
	t.Cleanup(m.Close)

	var execCmd tea.ExecCommand
	m.exec = func(c tea.ExecCommand, _ tea.ExecCallback) tea.Cmd {
		execCmd = c
		return nil
	}
	_ = m.openSettings()
	if execCmd == nil {
		t.Fatal("openSettings did not produce exec command")
	}
	var errBuf bytes.Buffer
	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = devNull.Close() }()
	execCmd.SetStdout(devNull)
	execCmd.SetStderr(&errBuf)
	if err := execCmd.Run(); err != nil {
		t.Fatalf("openSettings exec failed: %v", err)
	}
	if !strings.Contains(errBuf.String(), "stderr-from-child") {
		t.Fatalf("openSettings did not route stderr via funcExec.SetStderr: got %q", errBuf.String())
	}

	// Root step exec must also honour funcExec.SetStderr.
	sbe := &sandboxStderrBackend{fakeBackend: newFakeBackend(), script: script}
	m2 := New(context.Background(), sbe, Options{})
	t.Cleanup(m2.Close)
	var rootExec tea.ExecCommand
	m2.exec = func(c tea.ExecCommand, _ tea.ExecCallback) tea.Cmd {
		rootExec = c
		return nil
	}
	wz := newWizard()
	wz.host = client.Host{Name: "box", SSH: "dev@box"}
	wz.step = wzRootStep
	wz.rootPlan.Script = "#!/bin/sh\n"
	_ = wz.runRootStepExec(m2)
	if rootExec == nil {
		t.Fatal("runRootStepExec did not produce exec command")
	}
	var rootErr bytes.Buffer
	rootExec.SetStdout(devNull)
	rootExec.SetStderr(&rootErr)
	if err := rootExec.Run(); err != nil {
		t.Fatalf("runRootStepExec failed: %v", err)
	}
	if !strings.Contains(rootErr.String(), "stderr-from-child") {
		t.Fatalf("runRootStepExec did not route stderr via funcExec.SetStderr: got %q", rootErr.String())
	}
}

type sandboxStderrBackend struct {
	*fakeBackend
	script string
}

func (b *sandboxStderrBackend) EnsureSandboxRuntime(context.Context, client.Host, Conn, string, *api.CapProbe) (engine.EnsureHostRuntimeResult, error) {
	return engine.EnsureHostRuntimeResult{}, nil
}

func (b *sandboxStderrBackend) RootApplyCmd(ctx context.Context, _ client.Host, _ string) (*exec.Cmd, error) {
	return exec.CommandContext(ctx, b.script), nil
}

func (b *sandboxStderrBackend) SaveRootStep(client.RootStepRecord) error { return nil }
func (b *sandboxStderrBackend) WriteRootScript(string, string) (string, string, error) {
	return "", "", nil
}
func (b *sandboxStderrBackend) RefreshSSHMaster(context.Context, client.Host) {}
