package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestRunSSHConfigUsesStoreHomeDirAndFailsWithoutProcessFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("OpenSSH check uses POSIX paths")
	}
	// Explicit Store with empty HomeDir must fail with no_home instead of
	// falling back to os.UserHomeDir() and modifying the process user's ~/.ssh.
	emptyHomeStore := client.NewStore(client.Roots{
		ConfigDir: t.TempDir(),
		StateDir:  t.TempDir(),
		CacheDir:  t.TempDir(),
	})
	a := newApp(engine.Deps{Store: emptyHomeStore}, activeLocalHooks)
	cmd := sshConfigCmd()
	ios := &IOStreams{In: strings.NewReader(""), Out: io.Discard, ErrOut: io.Discard}
	attachIO(cmd, ios)
	cmd.SetContext(withApp(withIO(context.Background(), ios), a))

	err := runSSHConfig(cmd, false, true, false)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "no_home" {
		t.Fatalf("runSSHConfig with empty Store.HomeDir = %#v, want no_home", err)
	}

	// Explicit Store with custom HomeDir writes strictly under Store.HomeDir,
	// not process HOME.
	procHome := t.TempDir()
	t.Setenv("HOME", procHome)
	isoHome := t.TempDir()
	isoStore := client.NewStore(client.Roots{
		ConfigDir: t.TempDir(),
		StateDir:  t.TempDir(),
		CacheDir:  t.TempDir(),
		HomeDir:   isoHome,
	})
	a2 := newApp(engine.Deps{Store: isoStore}, activeLocalHooks)
	var errBuf bytes.Buffer
	cmd2 := sshConfigCmd()
	ios2 := &IOStreams{In: strings.NewReader(""), Out: io.Discard, ErrOut: &errBuf}
	attachIO(cmd2, ios2)
	cmd2.SetContext(withApp(withIO(context.Background(), ios2), a2))

	if err := runSSHConfig(cmd2, false, true, false); err != nil {
		t.Fatalf("runSSHConfig with explicit Store.HomeDir: %v", err)
	}
	wantCfg := filepath.Join(isoHome, ".ssh", brand.Name, "config")
	if _, err := os.Stat(wantCfg); err != nil {
		t.Fatalf("expected SSH config under Store.HomeDir (%s): %v", wantCfg, err)
	}
	if _, err := os.Stat(filepath.Join(procHome, ".ssh")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("runSSHConfig unexpectedly wrote to process HOME/.ssh: %v", err)
	}
}

func TestRunSSHConfigCleansControlCharsInPrintedPaths(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX path with ESC test")
	}
	dirtyHome := filepath.Join(t.TempDir(), "home\x1bcdir")
	if err := os.MkdirAll(dirtyHome, 0o700); err != nil {
		t.Fatal(err)
	}
	st := client.NewStore(client.Roots{
		ConfigDir: t.TempDir(),
		StateDir:  t.TempDir(),
		CacheDir:  t.TempDir(),
		HomeDir:   dirtyHome,
	})
	a := newApp(engine.Deps{Store: st}, activeLocalHooks)

	for _, pass := range []string{"first-write", "already-included"} {
		var errBuf bytes.Buffer
		cmd := sshConfigCmd()
		ios := &IOStreams{In: strings.NewReader(""), Out: io.Discard, ErrOut: &errBuf}
		attachIO(cmd, ios)
		cmd.SetContext(withApp(withIO(context.Background(), ios), a))

		if err := runSSHConfig(cmd, false, true, false); err != nil {
			t.Fatalf("runSSHConfig (%s): %v", pass, err)
		}
		if strings.Contains(errBuf.String(), "\x1b") {
			t.Fatalf("runSSHConfig (%s) leaked raw ESC control sequence in stderr: %q", pass, errBuf.String())
		}
	}
}

func TestSSHProxyAmbiguousHintUsesDottedTargetNotSSHProxy(t *testing.T) {
	newTestHost(t)
	id1 := newSession(t, "dup", "sleep", "60")
	id2 := newSession(t, "dup", "sleep", "60")

	cmd := sshProxyCmd()
	cmd.SetContext(withApp(context.Background(), defaultApp()))
	_, _, err := openSSHProxyBackend(cmd, "dup.box."+brand.Name)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "session_ambiguous" {
		t.Fatalf("openSSHProxyBackend(dup) = %#v, want session_ambiguous", err)
	}
	if strings.Contains(ue.Hint, "ssh-proxy") {
		t.Fatalf("session_ambiguous Hint exposed hidden ssh-proxy command: %q", ue.Hint)
	}
	want1 := id1 + ".box." + brand.Name
	want2 := id2 + ".box." + brand.Name
	if !strings.Contains(ue.Hint, want1) && !strings.Contains(ue.Hint, want2) {
		t.Fatalf("session_ambiguous Hint = %q, want dotted target %q or %q", ue.Hint, want1, want2)
	}
}

type deadlineCheckingLifecycle struct {
	tr        client.Transport
	deadlines []bool
}

func (*deadlineCheckingLifecycle) Status(context.Context) (string, error) {
	return client.MachineRunning, nil
}
func (*deadlineCheckingLifecycle) Start(context.Context) error   { return nil }
func (*deadlineCheckingLifecycle) Stop(context.Context) error    { return nil }
func (*deadlineCheckingLifecycle) Destroy(context.Context) error { return nil }

func (l *deadlineCheckingLifecycle) Transport(ctx context.Context, _ bool) (client.Transport, error) {
	_, ok := ctx.Deadline()
	l.deadlines = append(l.deadlines, ok)
	return l.tr, nil
}

func TestOpenSSHProxyBackendBoundsHostTransportTimeout(t *testing.T) {
	th := newTestHost(t)
	id := newSession(t, "web", "sleep", "60")

	lc := &deadlineCheckingLifecycle{tr: th.tr}
	provName := "ssh-proxy-deadline-test-" + id
	client.RegisterProvider(provName, func(client.Host) (client.Lifecycle, error) {
		return lc, nil
	})
	h := th.ch
	h.Name = "deadbox"
	h.Machine = &client.Machine{Provider: provName, ID: "m1"}
	if err := saveHost(context.Background(), h); err != nil {
		t.Fatal(err)
	}

	cmd := sshProxyCmd()
	cmd.SetContext(withApp(context.Background(), defaultApp()))
	_, cleanup, err := openSSHProxyBackend(cmd, id+".deadbox."+brand.Name)
	if err != nil {
		t.Fatalf("openSSHProxyBackend: %v", err)
	}
	cleanup()
	if len(lc.deadlines) < 2 {
		t.Fatalf("Transport calls = %d (%v), want at least 2 (resolve dial + HostTransport)", len(lc.deadlines), lc.deadlines)
	}
	for i, saw := range lc.deadlines {
		if !saw {
			t.Fatalf("Transport call %d had no deadline (deadlines=%v)", i, lc.deadlines)
		}
	}
}

func TestPrintWarningOmitsEmptyTryLineInTextAndJSON(t *testing.T) {
	// Text mode without hint: no bare "Try:" line.
	var textBuf bytes.Buffer
	printWarning(&textBuf, &client.UserError{Msg: "config warning", Hint: ""})
	if textBuf.String() != "Warning: config warning\n" {
		t.Fatalf("text warning without hint = %q, want %q", textBuf.String(), "Warning: config warning\n")
	}

	// Text mode with whitespace-only hint: also no bare "Try:" line.
	textBuf.Reset()
	printWarning(&textBuf, &client.UserError{Msg: "config warning", Hint: "   "})
	if textBuf.String() != "Warning: config warning\n" {
		t.Fatalf("text warning with blank hint = %q", textBuf.String())
	}

	// Text mode with hint: prints both lines.
	textBuf.Reset()
	printWarning(&textBuf, &client.UserError{Msg: "bad config", Hint: "Fix config.toml."})
	if textBuf.String() != "Warning: bad config\nTry: Fix config.toml.\n" {
		t.Fatalf("text warning with hint = %q", textBuf.String())
	}

	// JSON mode without hint: single JSON line without bare "Try:".
	var jsonBuf bytes.Buffer
	printWarning(stderrForIO(&jsonBuf, true, "bad_config"), &client.UserError{Msg: "config warning", Hint: ""})
	lines := strings.Split(strings.TrimSpace(jsonBuf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected 1 JSON warning line, got %d:\n%s", len(lines), jsonBuf.String())
	}
	var wl schema.WarningLine
	if err := json.Unmarshal([]byte(lines[0]), &wl); err != nil {
		t.Fatalf("decode warning JSON: %v", err)
	}
	if strings.Contains(wl.Warning.Message, "Try:") {
		t.Fatalf("JSON warning included bare Try: %q", wl.Warning.Message)
	}

	// JSON mode with hint: still a SINGLE JSON warning line containing both.
	jsonBuf.Reset()
	printWarning(stderrForIO(&jsonBuf, true, "bad_config"), &client.UserError{Msg: "bad config", Hint: "Fix config.toml."})
	lines = strings.Split(strings.TrimSpace(jsonBuf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected 1 JSON warning line with hint, got %d:\n%s", len(lines), jsonBuf.String())
	}
	if !strings.Contains(lines[0], "Try: Fix config.toml.") {
		t.Fatalf("JSON warning with hint missing Try: %s", lines[0])
	}
}
