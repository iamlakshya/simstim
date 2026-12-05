package cli

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
)

func installTestPlugin(t *testing.T, dir, name, script string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatalf("write plugin %s: %v", p, err)
	}
}

func TestPathPluginExecutionEnvPrecedenceAndExitCodes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell plugin test")
	}
	pluginDir := t.TempDir()
	ranShadow := filepath.Join(t.TempDir(), "shadow-ran")

	installTestPlugin(t, pluginDir, brand.Name+"-foo", `printf 'FOO|%s|%s|%s|%s|%s\n' "$*" "$`+brand.Env("API_LEVEL")+`" "$`+brand.Env("BIN")+`" "$NO_COLOR" "$`+brand.Env("NO_INPUT")+`"`)
	installTestPlugin(t, pluginDir, brand.Name+"-foo-bar", `read line; printf 'FOO_BAR|%s|%s\n' "$*" "$line"`)
	installTestPlugin(t, pluginDir, brand.Name+"-fail42", `echo "plugin stderr" >&2; exit 42`)
	// Shadow attempts on built-in and internal helpers must never execute.
	installTestPlugin(t, pluginDir, brand.Name+"-version", `touch `+ranShadow+`; exit 99`)
	installTestPlugin(t, pluginDir, brand.HostBinary, `touch `+ranShadow+`; exit 99`)
	installTestPlugin(t, pluginDir, brand.VTBinary, `touch `+ranShadow+`; exit 99`)
	installTestPlugin(t, pluginDir, brand.LaunchBinary, `touch `+ranShadow+`; exit 99`)

	t.Setenv("PATH", pluginDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("NO_COLOR", "")
	t.Setenv(brand.Env("NO_INPUT"), "")

	// 1. Longest-prefix match runs foo-bar, inherits stdin, passes --help verbatim.
	var out, errOut bytes.Buffer
	code := MainWithIO([]string{"foo", "bar", "--help", "--custom=1"}, &IOStreams{
		In:     strings.NewReader("hello-stdin\n"),
		Out:    &out,
		ErrOut: &errOut,
	})
	if code != 0 {
		t.Fatalf("foo bar exit = %d, want 0 (stderr: %s)", code, errOut.String())
	}
	if got, want := out.String(), "FOO_BAR|--help --custom=1|hello-stdin\n"; got != want {
		t.Fatalf("foo bar stdout = %q, want %q", got, want)
	}

	// 2. Leading root flags propagate NO_COLOR and <BRAND>_NO_INPUT, plus BIN and API_LEVEL.
	out.Reset()
	errOut.Reset()
	code = MainWithIO([]string{"--no-color", "--no-input", "foo", "other", "--x"}, &IOStreams{
		In:     strings.NewReader(""),
		Out:    &out,
		ErrOut: &errOut,
	})
	if code != 0 {
		t.Fatalf("foo other exit = %d, want 0 (stderr: %s)", code, errOut.String())
	}
	parts := strings.Split(strings.TrimSuffix(out.String(), "\n"), "|")
	if len(parts) != 6 || parts[0] != "FOO" || parts[1] != "other --x" || parts[2] != "1" || parts[3] == "" || parts[4] != "1" || parts[5] != "1" {
		t.Fatalf("unexpected foo output: %q", out.String())
	}

	// 3. Exact exit code propagation with no extra CLI wrapper noise.
	out.Reset()
	errOut.Reset()
	code = MainWithIO([]string{"fail42"}, &IOStreams{
		In:     strings.NewReader(""),
		Out:    &out,
		ErrOut: &errOut,
	})
	if code != 42 {
		t.Fatalf("fail42 exit = %d, want 42", code)
	}
	if errOut.String() != "plugin stderr\n" {
		t.Fatalf("fail42 stderr = %q, want raw plugin stderr only", errOut.String())
	}

	// 4. Built-in command always wins over <brand>-version plugin.
	out.Reset()
	errOut.Reset()
	code = MainWithIO([]string{"version"}, &IOStreams{
		In:     strings.NewReader(""),
		Out:    &out,
		ErrOut: &errOut,
	})
	if code != 0 || !strings.Contains(out.String(), "protocol") {
		t.Fatalf("built-in version failed or shadowed: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	if _, err := os.Stat(ranShadow); !os.IsNotExist(err) {
		t.Fatalf("built-in shadow plugin executed")
	}

	// 5. Internal helper names (vt, launch) cannot be invoked as plugins.
	for _, internal := range []string{"vt", "launch"} {
		out.Reset()
		errOut.Reset()
		code = MainWithIO([]string{internal}, &IOStreams{
			In:     strings.NewReader(""),
			Out:    &out,
			ErrOut: &errOut,
		})
		if code == 0 || code == 99 {
			t.Fatalf("internal binary %q executed as plugin: code=%d", internal, code)
		}
	}
	if _, err := os.Stat(ranShadow); !os.IsNotExist(err) {
		t.Fatalf("internal helper binary executed as plugin")
	}
}

func TestPathPluginsHelpSuggestionsAndCompletionNeverExecute(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell plugin test")
	}
	pluginDir := t.TempDir()
	touched := filepath.Join(t.TempDir(), "plugin-executed")

	installTestPlugin(t, pluginDir, brand.Name+"-alpha-one", `touch `+touched)
	installTestPlugin(t, pluginDir, brand.Name+"-alpha-two", `touch `+touched)
	installTestPlugin(t, pluginDir, brand.Name+"-my_tool", `touch `+touched)
	installTestPlugin(t, pluginDir, brand.Name+"-ls", `touch `+touched)
	installTestPlugin(t, pluginDir, brand.Name+"-ssh-config", `touch `+touched)
	installTestPlugin(t, pluginDir, brand.Name+"-ssh-proxy", `touch `+touched)
	installTestPlugin(t, pluginDir, brand.HostBinary, `touch `+touched)

	t.Setenv("PATH", pluginDir)

	// 1. --help lists Plugins: section (excluding shadowed built-ins and internal helpers).
	help := helpOutput(t, "--help")
	if !strings.Contains(help, "\nPlugins:\n") {
		t.Fatalf("--help missing Plugins section:\n%s", help)
	}
	if !strings.Contains(help, "alpha one") || !strings.Contains(help, "my-tool") {
		t.Fatalf("--help missing discovered plugins:\n%s", help)
	}
	if strings.Contains(help, brand.HostBinary) || strings.Contains(help, brand.Name+"-ls") || strings.Contains(help, "ssh config") || strings.Contains(help, "ssh proxy") {
		t.Fatalf("--help leaked internal or shadowed plugin:\n%s", help)
	}

	// 2. help <plugin> prints safe info without executing the plugin.
	pHelp := helpOutput(t, "help", "alpha", "one")
	if !strings.Contains(pHelp, "Plugin: "+brand.Name+" alpha one") || !strings.Contains(pHelp, "does not execute them") {
		t.Fatalf("unexpected plugin help:\n%s", pHelp)
	}

	// 3. Unknown command typo suggests installed plugin.
	var out, errOut bytes.Buffer
	code := MainWithIO([]string{"my-tol"}, &IOStreams{
		In:     strings.NewReader(""),
		Out:    &out,
		ErrOut: &errOut,
	})
	if code == 0 {
		t.Fatalf("typo unexpectedly exited 0")
	}
	if !strings.Contains(errOut.String(), "my-tool") {
		t.Fatalf("typo error did not suggest my-tool:\n%s", errOut.String())
	}

	// 4. Shell completion lists top-level plugins and multi-word subcommands without executing them.
	compTop := helpOutput(t, "__complete", "")
	if !strings.Contains(compTop, "alpha\tPlugin subcommands") || !strings.Contains(compTop, "my-tool\tPlugin ("+brand.Name+"-my_tool)") {
		t.Fatalf("__complete root missing plugins:\n%s", compTop)
	}
	compSub := helpOutput(t, "__complete", "alpha", "")
	if !strings.Contains(compSub, "one\tPlugin ("+brand.Name+"-alpha-one)") || !strings.Contains(compSub, "two\tPlugin ("+brand.Name+"-alpha-two)") {
		t.Fatalf("__complete alpha missing subcommands:\n%s", compSub)
	}

	if _, err := os.Stat(touched); !os.IsNotExist(err) {
		t.Fatalf("help or completion executed an unvetted plugin binary")
	}
}

func TestPathPluginWaitDelayGracefulInterruptAndPreStartCancel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell plugin test")
	}
	pluginDir := t.TempDir()
	pidDir := t.TempDir()
	pidFile := filepath.Join(pidDir, "child.pid")
	gracefulPidFile := filepath.Join(pidDir, "graceful.pid")
	sigMarker := filepath.Join(t.TempDir(), "sigint.txt")

	installTestPlugin(t, pluginDir, brand.Name+"-pipechild", `sleep 30 & echo $! > "`+pidFile+`"; echo ok; exit 0`)
	// Background sleep + wait lets /bin/sh interrupt immediately on SIGINT
	// instead of deferring the trap until a foreground sleep finishes (POSIX 2.11).
	installTestPlugin(t, pluginDir, brand.Name+"-graceful",
		`sleep 30 </dev/null >/dev/null 2>&1 & pid=$!; echo "$pid" > "`+gracefulPidFile+`"; `+
			`trap 'kill "$pid" 2>/dev/null || true; echo caught > "`+sigMarker+`"; exit 130' INT; `+
			`echo ready; wait "$pid"`)
	t.Setenv("PATH", pluginDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Cleanup(func() {
		for _, pf := range []string{pidFile, gracefulPidFile} {
			if b, err := os.ReadFile(pf); err == nil {
				if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 0 {
					if proc, err := os.FindProcess(pid); err == nil {
						_ = proc.Kill()
					}
				}
			}
		}
	})

	origDelay := pluginWaitDelay
	t.Cleanup(func() { pluginWaitDelay = origDelay })

	// 1. Plugin exiting 0 with a pipe-holding grandchild must return 0 once WaitDelay elapses.
	pluginWaitDelay = 80 * time.Millisecond
	var out, errOut bytes.Buffer
	code, matched := tryRunPlugin(context.Background(), Root(), []string{"pipechild"}, &IOStreams{
		In:     strings.NewReader(""),
		Out:    &out,
		ErrOut: &errOut,
	})
	if !matched || code != 0 || strings.TrimSpace(out.String()) != "ok" {
		t.Fatalf("pipechild = (code=%d matched=%v out=%q err=%q), want (0, true, ok)", code, matched, out.String(), errOut.String())
	}

	// 2. Cancelling ctx sends os.Interrupt (not immediate SIGKILL) so plugin can trap INT and exit 130.
	// Restore the real production WaitDelay (2s) so slow runners do not escalate
	// to SIGKILL (137) while the shell executes its INT trap.
	pluginWaitDelay = origDelay
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gracefulRoot := Root()
	type gracefulRes struct {
		code   int
		errOut string
	}
	done := make(chan gracefulRes, 1)
	go func() {
		var gErr bytes.Buffer
		c, _ := tryRunPlugin(ctx, gracefulRoot, []string{"graceful"}, &IOStreams{
			In:     strings.NewReader(""),
			Out:    pw,
			ErrOut: &gErr,
		})
		_ = pw.Close()
		done <- gracefulRes{code: c, errOut: gErr.String()}
	}()
	readyLine, err := bufio.NewReader(pr).ReadString('\n')
	if err != nil || strings.TrimSpace(readyLine) != "ready" {
		t.Fatalf("wait ready = (%q, %v), want ready", readyLine, err)
	}
	cancel()
	res := <-done
	if res.code != 130 {
		t.Fatalf("graceful interrupt exit code = %d, want 130 (stderr=%q)", res.code, res.errOut)
	}
	if b, err := os.ReadFile(sigMarker); err != nil || strings.TrimSpace(string(b)) != "caught" {
		t.Fatalf("SIGINT trap marker = (%q, %v), want caught", string(b), err)
	}

	// 3. Pre-start cancelled ctx must report cancellation (130), not plugin_exec_failed.
	preCtx, preCancel := context.WithCancel(context.Background())
	preCancel()
	var preErr bytes.Buffer
	code, matched = tryRunPlugin(preCtx, Root(), []string{"pipechild"}, &IOStreams{
		In:     strings.NewReader(""),
		Out:    &bytes.Buffer{},
		ErrOut: &preErr,
	})
	if !matched || code != 130 || strings.Contains(preErr.String(), "is executable") {
		t.Fatalf("pre-start cancel = (code=%d matched=%v err=%q), want 130 without executable hint", code, matched, preErr.String())
	}
}
