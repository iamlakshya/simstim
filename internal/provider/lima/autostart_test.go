package lima

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/provider"
)

// autostartFakeLimactl handles list/create/start/stop/delete/autostart for macOS autostart tests.
const autostartFakeLimactl = `#!/bin/sh
echo "$*" >> "$FAKE_DIR/calls"
cmd=$1; shift
case $cmd in
--version) echo "limactl version 2.3.0" ;;
list)
  for f in "$FAKE_DIR"/inst-*; do
    [ -f "$f" ] || continue
    i=${f##*/inst-}
    st=$(cat "$f")
    printf '{"name":"%s","status":"%s","dir":"%s/dir-%s","vmType":"vz","sshConfigFile":"%s/ssh-%s","config":{"networkOpts":{"hostLoopback":false},"nestedVirtualization":false}}\n' "$i" "$st" "$FAKE_DIR" "$i" "$FAKE_DIR" "$i"
  done ;;
create)
  inst=""
  for a; do case $a in --name=*) inst=${a#--name=} ;; esac; done
  mkdir -p "$FAKE_DIR/dir-$inst"
  echo "Stopped" > "$FAKE_DIR/inst-$inst" ;;
start)
  for a; do inst=$a; done
  echo "Running" > "$FAKE_DIR/inst-$inst" ;;
stop)
  for a; do inst=$a; done
  echo "Stopped" > "$FAKE_DIR/inst-$inst" ;;
delete)
  for a; do inst=$a; done
  rm -f "$FAKE_DIR/inst-$inst" ;;
autostart)
  sub=$1; shift
  cond="login"
  for a; do
    case $a in
      --condition=*) cond=${a#--condition=} ;;
      *) inst=$a ;;
    esac
  done
  case $sub in
    enable)
      if [ "$cond" = boot ]; then
        touch "$DAEMON_DIR/io.lima-vm.daemon.$inst.plist"
        echo "Running" > "$FAKE_DIR/inst-$inst"
      else
        touch "$AGENT_DIR/io.lima-vm.autostart.$inst.plist"
      fi ;;
    disable)
      rm -f "$DAEMON_DIR/io.lima-vm.daemon.$inst.plist" "$AGENT_DIR/io.lima-vm.autostart.$inst.plist" ;;
  esac ;;
esac
`

func TestAutostartLifecycleAndDoctorCheck(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake limactl requires POSIX")
	}
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	daemonDir := filepath.Join(root, "LaunchDaemons")
	agentDir := filepath.Join(root, "LaunchAgents")
	for _, d := range []string{binDir, daemonDir, agentDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(binDir, "limactl"), []byte(autostartFakeLimactl), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_DIR", root)
	t.Setenv("DAEMON_DIR", daemonDir)
	t.Setenv("AGENT_DIR", agentDir)

	origOS := goos
	origDaemon, origAgent := daemonPlistDir, agentPlistDir
	origSudo, origPoll := sudoAvailable, bootWaitPoll
	t.Cleanup(func() {
		goos = origOS
		daemonPlistDir, agentPlistDir = origDaemon, origAgent
		sudoAvailable, bootWaitPoll = origSudo, origPoll
	})
	goos = "darwin"
	daemonPlistDir = func() string { return daemonDir }
	agentPlistDir = func() (string, error) { return agentDir, nil }
	bootWaitPoll = 10 * time.Millisecond

	autostartState := func(inst string) string {
		t.Helper()
		st, err := AutostartState(inst)
		if err != nil {
			t.Fatalf("AutostartState(%q): %v", inst, err)
		}
		return st
	}

	ctx := context.Background()
	p := Provider{}

	// 1. Explicit boot without sudo -> fails with autostart_sudo and deletes the VM.
	sudoAvailable = func(context.Context) bool { return false }
	if _, err := p.Create(ctx, provider.Request{
		Name: "nosudo", Autostart: AutostartBoot, AutostartExplicit: true,
	}); err == nil {
		t.Fatal("Create with explicit boot and no sudo succeeded")
	} else {
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Code != "autostart_sudo" {
			t.Fatalf("err = %+v, want autostart_sudo", err)
		}
	}
	if in, _ := find(ctx, provider.MachineName("nosudo")); in != nil {
		t.Error("failed autostart left orphan VM behind")
	}

	// 2. Implicit boot without sudo -> falls back to login LaunchAgent, prints boot command.
	var out bytes.Buffer
	hLogin, err := p.Create(ctx, provider.Request{
		Name: "maclogin", Autostart: AutostartBoot, AutostartExplicit: false, Out: &out,
	})
	if err != nil {
		t.Fatalf("Create fallback to login: %v", err)
	}
	if hLogin.Machine.Autostart != AutostartLogin {
		t.Fatalf("Autostart = %q, want login", hLogin.Machine.Autostart)
	}
	if !strings.Contains(out.String(), "--condition=boot --keep-alive") {
		t.Errorf("fallback output did not print boot command with --keep-alive:\n%s", out.String())
	}
	if c, ok := AutostartCheck(ctx, hLogin); !ok || !c.OK || !strings.Contains(c.Detail, "starts at login") {
		t.Errorf("AutostartCheck(login) = %+v, %v", c, ok)
	}
	// Destroy unregisters LaunchAgent before deleting VM.
	lc, err := p.Open(hLogin)
	if err != nil {
		t.Fatal(err)
	}
	if err := lc.Destroy(ctx); err != nil {
		t.Fatalf("Destroy(login): %v", err)
	}
	if autostartState(hLogin.Machine.ID) != AutostartOff {
		t.Error("Destroy left LaunchAgent plist behind")
	}

	// 3. Boot with sudo available -> stops VM, enables boot LaunchDaemon, waits for Running.
	sudoAvailable = func(context.Context) bool { return true }
	hBoot, err := p.Create(ctx, provider.Request{
		Name: "macboot", Autostart: AutostartBoot, AutostartExplicit: true,
	})
	if err != nil {
		t.Fatalf("Create boot: %v", err)
	}
	if hBoot.Machine.Autostart != AutostartBoot || autostartState(hBoot.Machine.ID) != AutostartBoot {
		t.Fatalf("boot state = %q / %q", hBoot.Machine.Autostart, autostartState(hBoot.Machine.ID))
	}
	if c, ok := AutostartCheck(ctx, hBoot); !ok || !c.OK || !strings.Contains(c.Detail, "starts at boot") {
		t.Errorf("AutostartCheck(boot) = %+v, %v", c, ok)
	}

	// 4. Plain Lima VM with no autostart or autostart = "off" -> AutostartCheck returns false.
	plain := client.Host{Name: "plain", Machine: &client.Machine{Provider: "lima", ID: provider.MachineName("plain")}}
	if _, ok := AutostartCheck(ctx, plain); ok {
		t.Error("AutostartCheck returned true for plain VM with no autostart")
	}
	wantOff := client.Host{Name: "plain", Machine: &client.Machine{Provider: "lima", ID: provider.MachineName("plain"), Autostart: AutostartOff}}
	if _, ok := AutostartCheck(ctx, wantOff); ok {
		t.Error("AutostartCheck returned true for autostart = off with no plist")
	}
	// If autostart = "off" in config while a plist is still registered, doctor reports Fix: autostart disable.
	bootAsOff := hBoot
	bootAsOff.Machine = &client.Machine{Provider: "lima", ID: hBoot.Machine.ID, Autostart: AutostartOff}
	if c, ok := AutostartCheck(ctx, bootAsOff); !ok || c.OK || !strings.Contains(c.Fix, "autostart disable "+hBoot.Machine.ID) {
		t.Errorf("AutostartCheck(want=off, state=boot) = %+v, %v", c, ok)
	}

	// 5. Destroy on a boot-autostart VM:
	// 5a. Piped (Interactive=false) without sudo -> fails with autostart_sudo even when InputAllowed(ctx) is true.
	sudoAvailable = func(context.Context) bool { return false }
	bc, err := p.Open(hBoot)
	if err != nil {
		t.Fatal(err)
	}
	var ue *client.UserError
	if err := bc.Destroy(ctx); !errors.As(err, &ue) || ue.Code != "autostart_sudo" || !strings.Contains(ue.Hint, "autostart disable "+hBoot.Machine.ID) {
		t.Fatalf("Destroy(boot, no tty, no sudo) = %+v, want autostart_sudo", err)
	}
	if autostartState(hBoot.Machine.ID) != AutostartBoot {
		t.Error("Destroy without sudo removed plist")
	}
	// 5b. Explicit --no-input even if Streams.Interactive=true -> still refuses without sudo.
	ttyCtx := client.WithStreams(ctx, client.Streams{In: strings.NewReader(""), Err: &bytes.Buffer{}, Interactive: true})
	if err := bc.Destroy(client.WithoutInput(ttyCtx)); !errors.As(err, &ue) || ue.Code != "autostart_sudo" {
		t.Fatalf("Destroy(boot, --no-input, no sudo) = %+v, want autostart_sudo", err)
	}
	// 5c. With passwordless sudo (non-interactive) -> disables LaunchDaemon and deletes VM.
	sudoAvailable = func(context.Context) bool { return true }
	if err := bc.Destroy(client.WithoutInput(ctx)); err != nil {
		t.Fatalf("Destroy(boot, sudo): %v", err)
	}
	if autostartState(hBoot.Machine.ID) != AutostartOff {
		t.Error("Destroy(boot, sudo) left LaunchDaemon plist behind")
	}
	if in, _ := find(ctx, hBoot.Machine.ID); in != nil {
		t.Error("Destroy(boot, sudo) left VM behind")
	}

	// 5d. Interactive terminal without passwordless sudo -> invokes interactive path with context streams and succeeds.
	hBoot2, err := p.Create(ctx, provider.Request{
		Name: "macboot2", Autostart: AutostartBoot, AutostartExplicit: true,
	})
	if err != nil {
		t.Fatalf("Create boot2: %v", err)
	}
	sudoAvailable = func(context.Context) bool { return false }
	bc2, err := p.Open(hBoot2)
	if err != nil {
		t.Fatal(err)
	}
	if err := bc2.Destroy(ttyCtx); err != nil {
		t.Fatalf("Destroy(boot, interactive): %v", err)
	}
	if autostartState(hBoot2.Machine.ID) != AutostartOff {
		t.Error("Destroy(boot, interactive) left LaunchDaemon plist behind")
	}

	// 6. Missing plist on a host expecting boot -> warns with enable command including --keep-alive.
	if c, ok := AutostartCheck(ctx, hBoot); !ok || c.OK || !strings.Contains(c.Fix, "autostart enable --condition=boot --keep-alive") {
		t.Errorf("AutostartCheck(missing) = %+v, %v", c, ok)
	}
	// Unusual condition value is shell-quoted in Fix.
	oddCond := client.Host{Name: "odd", Machine: &client.Machine{Provider: "lima", ID: "inst odd", Autostart: "boot;rm"}}
	if c, ok := AutostartCheck(ctx, oddCond); !ok || !strings.Contains(c.Fix, "--condition='boot;rm'") || !strings.Contains(c.Fix, "'inst odd'") {
		t.Errorf("AutostartCheck(odd) did not shell-quote cond/inst: %+v", c)
	}
}

func TestWaitRunningBoundsHungList(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake limactl requires POSIX")
	}
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	binDir := t.TempDir()
	script := "#!/bin/sh\nif [ \"$1\" = list ]; then exec sleep 5; fi\n"
	if err := os.WriteFile(filepath.Join(binDir, "limactl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	origTimeout, origPoll := bootWaitTimeout, bootWaitPoll
	bootWaitTimeout = 150 * time.Millisecond
	bootWaitPoll = 10 * time.Millisecond
	t.Cleanup(func() {
		bootWaitTimeout, bootWaitPoll = origTimeout, origPoll
	})

	start := time.Now()
	err := waitRunning(context.Background(), "hung-vm")
	elapsed := time.Since(start)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "lima_autostart" {
		t.Fatalf("waitRunning = %+v, want lima_autostart", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("waitRunning took %v, did not bound stuck limactl list", elapsed)
	}
}

func TestRunAutostartUsesContextStreams(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake limactl requires POSIX")
	}
	binDir := t.TempDir()
	script := "#!/bin/sh\nIFS= read -r line\nprintf 'got:%s\\n' \"$line\"\n"
	if err := os.WriteFile(filepath.Join(binDir, "limactl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	var errBuf bytes.Buffer
	ctx := client.WithStreams(context.Background(), client.Streams{
		In:          strings.NewReader("sudo-answer\n"),
		Err:         &errBuf,
		Interactive: true,
	})
	if err := runAutostart(ctx, nil, "limactl", true, "autostart", "disable", "inst"); err != nil {
		t.Fatalf("runAutostart: %v", err)
	}
	if strings.TrimSpace(errBuf.String()) != "got:sudo-answer" {
		t.Fatalf("stderr output = %q, want got:sudo-answer", errBuf.String())
	}
}

func TestAutostartStateSurfacesStatAndHomeErrors(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX directory permission modes required")
	}
	origOS := goos
	origDaemon, origAgent := daemonPlistDir, agentPlistDir
	t.Cleanup(func() {
		goos = origOS
		daemonPlistDir, agentPlistDir = origDaemon, origAgent
	})
	goos = "darwin"

	// 1. Non-ENOENT stat error (ENOTDIR via file as parent) must surface from
	// AutostartState, refuse DisableAutostart, and fail AutostartCheck.
	notDir := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	daemonPlistDir = func() string { return notDir }
	agentPlistDir = func() (string, error) { return t.TempDir(), nil }

	if st, err := AutostartState("testvm"); err == nil || st != "" {
		t.Fatalf("AutostartState on ENOTDIR = (%q, %v), want error", st, err)
	}
	var ue *client.UserError
	if err := DisableAutostart(context.Background(), "testvm"); !errors.As(err, &ue) || ue.Code != "lima_autostart" {
		t.Fatalf("DisableAutostart on ENOTDIR = %+v, want lima_autostart error", err)
	}
	plain := client.Host{Name: "mac", Machine: &client.Machine{Provider: "lima", ID: "testvm"}}
	if c, ok := AutostartCheck(context.Background(), plain); !ok || c.OK || !strings.Contains(c.Detail, "could not check autostart state") {
		t.Fatalf("AutostartCheck on ENOTDIR = (%+v, %v), want failing check", c, ok)
	}

	// 2. Unavailable HOME must return an error and never probe CWD-relative Library/LaunchAgents.
	daemonPlistDir = func() string { return t.TempDir() }
	agentPlistDir = defaultAgentPlistDir
	cwd := t.TempDir()
	relPlist := filepath.Join(cwd, "Library", "LaunchAgents", "io.lima-vm.autostart.cwdvm.plist")
	if err := os.MkdirAll(filepath.Dir(relPlist), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(relPlist, []byte("decoy"), 0o600); err != nil {
		t.Fatal(err)
	}
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(cwd); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	t.Setenv("HOME", "")

	if st, err := AutostartState("cwdvm"); err == nil || st != "" {
		t.Fatalf("AutostartState with empty HOME = (%q, %v), want error and no CWD match", st, err)
	}
}
