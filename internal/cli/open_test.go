package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/sshconfig"
	"github.com/iamlakshya/simstim/internal/engine"
)

func setupFakeOpenHooks(t *testing.T, editors ...string) (*string, *[]string) {
	t.Helper()
	oldLook := lookPath
	oldLaunch := openEditorLauncher
	t.Cleanup(func() {
		lookPath = oldLook
		openEditorLauncher = oldLaunch
	})
	lookPath = func(name string) (string, error) {
		if slices.Contains(editors, name) {
			return "/usr/local/bin/" + name, nil
		}
		return "", errors.New("not found")
	}
	var gotBin string
	var gotArgs []string
	openEditorLauncher = func(_ context.Context, bin string, args []string) error {
		gotBin = bin
		gotArgs = append([]string(nil), args...)
		return nil
	}
	return &gotBin, &gotArgs
}

func configureFakeSSH(t *testing.T, home string) {
	t.Helper()
	key, err := sshconfig.EnsureHostKey(client.StateDir())
	if err != nil {
		t.Fatalf("EnsureHostKey: %v", err)
	}
	if _, _, err := sshconfig.WriteFiles(home, key, brand.Name); err != nil {
		t.Fatalf("WriteFiles: %v", err)
	}
	if _, err := sshconfig.EnsureInclude(home); err != nil {
		t.Fatalf("EnsureInclude: %v", err)
	}
}

func TestOpenEditorsAndOneTimeNotice(t *testing.T) {
	th := newTestHost(t)
	configureFakeSSH(t, th.h.Home)
	id := newSession(t, "auth-fix", "sleep", "60")
	gotBin, gotArgs := setupFakeOpenHooks(t, "code", "cursor", "zed")

	// First run: auto-detects code, launches Remote-SSH, shows TrustNotice once.
	errOut := okSaid(t, "open", "box/auth-fix")
	if !strings.Contains(errOut, sshconfig.TrustNotice) {
		t.Errorf("first open missing TrustNotice:\n%s", errOut)
	}
	if !strings.Contains(errOut, "Opened auth-fix on box in code.") {
		t.Errorf("first open missing confirmation:\n%s", errOut)
	}
	wantHost := id + ".box." + brand.Name
	if *gotBin != "/usr/local/bin/code" || len(*gotArgs) != 3 || (*gotArgs)[0] != "--remote" || (*gotArgs)[1] != "ssh-remote+"+wantHost {
		t.Errorf("code invocation = (%q, %v)", *gotBin, *gotArgs)
	}

	// Second run with config default [sessions] editor = "cursor": no duplicate TrustNotice.
	writeConfigFiles(t, "[sessions]\neditor = \"cursor\"\n", "")
	errOut = okSaid(t, "open", "box/auth-fix")
	if strings.Contains(errOut, sshconfig.TrustNotice) {
		t.Errorf("second open printed TrustNotice again:\n%s", errOut)
	}
	if !strings.Contains(errOut, "Opened auth-fix on box in cursor.") {
		t.Errorf("cursor open stderr = %q", errOut)
	}
	if *gotBin != "/usr/local/bin/cursor" || (*gotArgs)[1] != "ssh-remote+"+wantHost {
		t.Errorf("cursor invocation = (%q, %v)", *gotBin, *gotArgs)
	}

	// --editor zed overrides config.toml and passes ssh://<target><workspace>.
	errOut = okSaid(t, "open", "box/auth-fix", "--editor", "zed")
	if !strings.Contains(errOut, "Opened auth-fix on box in zed.") {
		t.Errorf("zed open stderr = %q", errOut)
	}
	if *gotBin != "/usr/local/bin/zed" || len(*gotArgs) != 1 || !strings.HasPrefix((*gotArgs)[0], "ssh://"+wantHost+"/") {
		t.Errorf("zed invocation = (%q, %v)", *gotBin, *gotArgs)
	}
}

func TestOpenMissingSSHConfigPromptsAndSetup(t *testing.T) {
	th := newTestHost(t)
	// Fake ssh that rejects CVE-2023-51385 probe hostname so CheckLocalOpenSSH passes.
	th.h.Script("ssh", `case " $* " in *"probe\$x"*|*'probe$x'*) exit 255;; esac
for a; do last=$a; done
exec sh -c "$last"
`)
	id := newSession(t, "auth-fix", "sleep", "60")
	gotBin, gotArgs := setupFakeOpenHooks(t, "code")

	// With --no-input and no --yes, missing ssh-config fails with exit code 4 and names --yes.
	got, code := lineErr(t, "open", "box/auth-fix", "--no-input")
	if code != 4 || !strings.Contains(got, "open needs a yes to set up SSH configuration, and input is off") ||
		!strings.Contains(got, "Try: "+brand.Name+" open box/"+id+" --no-input --yes") {
		t.Fatalf("open --no-input without ssh-config: exit %d\n%s", code, got)
	}
	if sshconfig.IsConfigured(th.h.Home) {
		t.Fatal("open --no-input modified ~/.ssh")
	}

	// At a terminal, answering 'n' cancels without touching ~/.ssh.
	t.Setenv(noInputEnv, "")
	term, done := inTerminal(t, "open", "box/auth-fix")
	term.WaitFor("Set up SSH configuration for *." + brand.Name + " in ~/.ssh/config? [y/N] ")
	term.Type("n\r")
	if err := wait(t, done); !isCancel(err) {
		t.Fatalf("open cancel = %v, want cancel", err)
	}
	if sshconfig.IsConfigured(th.h.Home) {
		t.Fatal("answering no modified ~/.ssh")
	}

	// Answering 'y' at a terminal sets up SSH config and opens the editor.
	term, done = inTerminal(t, "open", "box/auth-fix")
	term.WaitFor("Set up SSH configuration for *." + brand.Name + " in ~/.ssh/config? [y/N] ")
	term.Type("y\r")
	if err := wait(t, done); err != nil {
		t.Fatalf("open confirm yes: %v", err)
	}
	if !sshconfig.IsConfigured(th.h.Home) {
		t.Fatal("answering yes did not configure ~/.ssh")
	}
	if _, _, err := sshconfig.Remove(th.h.Home); err != nil {
		t.Fatalf("Remove: %v", err)
	}

	// Passing --yes sets up SSH config and launches the editor.
	errOut := okSaid(t, "open", "box/auth-fix", "--yes", "--no-input")
	if !sshconfig.IsConfigured(th.h.Home) {
		t.Fatal("open --yes did not configure ~/.ssh")
	}
	if !strings.Contains(errOut, "Set up SSH configuration for *."+brand.Name+".") ||
		!strings.Contains(errOut, "Opened auth-fix on box in code.") {
		t.Errorf("open --yes stderr = %q", errOut)
	}
	if *gotBin != "/usr/local/bin/code" || (*gotArgs)[1] != "ssh-remote+"+id+".box."+brand.Name {
		t.Errorf("open --yes launched (%q, %v)", *gotBin, *gotArgs)
	}
	if _, err := os.Stat(filepath.Join(th.h.Home, ".ssh", brand.Name, "config")); err != nil {
		t.Errorf("missing generated ssh config: %v", err)
	}
}

func TestOpenErrorsAndConfigCheck(t *testing.T) {
	th := newTestHost(t)
	configureFakeSSH(t, th.h.Home)
	setupFakeOpenHooks(t, "code")

	// Invalid --editor value fails with exit code 2.
	got, code := lineErr(t, "open", "box/auth-fix", "--editor", "vim")
	if code != 2 || !strings.Contains(got, `unknown editor "vim"`) {
		t.Errorf("bad editor: exit %d\n%s", code, got)
	}

	// Missing session arg with --no-input fails with exit code 2.
	got, code = lineErr(t, "open", "--no-input")
	if code != 2 || !strings.Contains(got, "open needs a session") {
		t.Errorf("open --no-input: exit %d\n%s", code, got)
	}

	// Stopped/ended session fails with a resume hint.
	id := newSession(t, "stopped-one", "sleep", "60")
	okSaid(t, "stop", "box/"+id)
	got, code = lineErr(t, "open", "box/"+id)
	if code != 1 || !strings.Contains(got, "is not running") || !strings.Contains(got, brand.Name+" resume box/"+id) {
		t.Errorf("stopped session open: exit %d\n%s", code, got)
	}

	// config check validates [sessions] editor.
	writeConfigFiles(t, "[sessions]\neditor = \"zed\"\n", "")
	if out := ok(t, "config", "check"); !strings.Contains(out, "config.toml: no problems") {
		t.Errorf("config check valid editor = %q", out)
	}
	writeConfigFiles(t, "[sessions]\neditor = \"vimm\"\n", "")
	out, errOut, err := runApart(t, "config", "check")
	if err == nil || !strings.Contains(out+errOut, `sessions.editor must be "code", "cursor" or "zed"`) {
		t.Errorf("config check invalid editor: err=%v\nout=%s\nerr=%s", err, out, errOut)
	}
}

func TestEnsureOpenSSHConfigUsesStoreHomeDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX fake ssh script")
	}
	realHome := t.TempDir()
	t.Setenv("HOME", realHome)
	configureFakeSSH(t, realHome)

	isoRoot := t.TempDir()
	isoHome := filepath.Join(isoRoot, "iso-home")
	if err := os.MkdirAll(isoHome, 0o700); err != nil {
		t.Fatal(err)
	}
	isoStore := client.NewStore(client.Roots{
		ConfigDir:  filepath.Join(isoRoot, "config"),
		CacheDir:   filepath.Join(isoRoot, "cache"),
		StateDir:   filepath.Join(isoRoot, "state"),
		HomeDir:    isoHome,
		RuntimeDir: filepath.Join(isoRoot, "run"),
	})
	a := newApp(engine.Deps{Store: isoStore}, localSessionHooks{})
	cmd := &cobra.Command{Use: "open"}
	cmd.SetContext(withApp(client.WithStore(context.Background(), isoStore), a))

	oldLook := lookPath
	t.Cleanup(func() { lookPath = oldLook })
	lookPath = func(string) (string, error) { return "/usr/bin/ssh", nil }
	// Use a fake ssh binary in PATH so CheckLocalOpenSSH succeeds offline.
	binDir := t.TempDir()
	fakeSSH := filepath.Join(binDir, "ssh")
	if err := os.WriteFile(fakeSSH, []byte("#!/bin/sh\ncase \" $* \" in *'probe$x'*) exit 255;; esac\necho 'OpenSSH_9.9p1' >&2\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	if err := ensureOpenSSHConfig(cmd, "box", "s1", true); err != nil {
		t.Fatalf("ensureOpenSSHConfig: %v", err)
	}
	if !sshconfig.IsConfigured(isoHome) {
		t.Fatalf("expected SSH config in isolated Store HomeDir %s", isoHome)
	}
}
