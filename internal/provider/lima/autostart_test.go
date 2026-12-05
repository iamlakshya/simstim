package lima

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/provider"
)

// startFakeSSH starts a loopback TCP listener that drops the first rejectFirst
// connections without sending a banner (simulating Lima's hostagent forwarding
// before guest sshd is ready) and writes an SSH banner to subsequent ones.
func startFakeSSH(t *testing.T, rejectFirst int32) (port int, hits *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hits = &atomic.Int32{}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n := hits.Add(1)
			if n > rejectFirst {
				_, _ = c.Write([]byte("SSH-2.0-OpenSSH_test\r\n"))
			}
			_ = c.Close()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return ln.Addr().(*net.TCPAddr).Port, hits
}

// closedLoopbackPort returns a loopback TCP port that refuses connections.
func closedLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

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
    port=${FAKE_SSH_PORT:-0}
    if [ -f "$FAKE_DIR/port-$i" ]; then
      port=$(cat "$FAKE_DIR/port-$i")
    fi
    if [ "$st" = Running ] && [ -f "$FAKE_DIR/delay-port-$i" ]; then
      # First Running list after boot autostart reports the refused port, then switches
      # to the live port so tests cover Connection refused -> ready recovery.
      next=$(cat "$FAKE_DIR/delay-port-$i")
      mv "$FAKE_DIR/delay-port-$i" "$FAKE_DIR/port-$i"
      [ -f "$FAKE_DIR/ssh-$i" ] && printf 'Host lima-%s\n  Port %s\n' "$i" "$next" > "$FAKE_DIR/ssh-$i"
    fi
    printf '{"name":"%s","status":"%s","dir":"%s/dir-%s","vmType":"vz","sshAddress":"127.0.0.1","sshLocalPort":%s,"sshConfigFile":"%s/ssh-%s","config":{"networkOpts":{"hostLoopback":false},"nestedVirtualization":false}}\n' "$i" "$st" "$FAKE_DIR" "$i" "$port" "$FAKE_DIR" "$i"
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

	sshPort, sshHits := startFakeSSH(t, 1)
	t.Setenv("FAKE_SSH_PORT", strconv.Itoa(sshPort))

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

	// 2. Implicit boot without sudo -> falls back to login LaunchAgent, waits for SSH, prints boot command.
	var out bytes.Buffer
	hLogin, err := p.Create(ctx, provider.Request{
		Name: "maclogin", Autostart: AutostartBoot, AutostartExplicit: false, Out: &out,
	})
	if err != nil {
		t.Fatalf("Create fallback to login: %v", err)
	}
	if sshHits.Load() < 2 {
		t.Errorf("login autostart did not retry until SSH banner answered (hits=%d)", sshHits.Load())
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

	// 3. Boot with sudo available -> stops VM, enables boot LaunchDaemon, waits through
	// Connection refused and pre-banner EOF until SSH answers.
	sudoAvailable = func(context.Context) bool { return true }
	bootPort, bootHits := startFakeSSH(t, 1)
	refusedPort := closedLoopbackPort(t)
	bootInst := provider.MachineName("macboot")
	if err := os.WriteFile(filepath.Join(root, "port-"+bootInst), []byte(strconv.Itoa(refusedPort)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "delay-port-"+bootInst), []byte(strconv.Itoa(bootPort)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ssh-"+bootInst), []byte(fmt.Sprintf("Host lima-%s\n  Port %d\n", bootInst, refusedPort)), 0o600); err != nil {
		t.Fatal(err)
	}
	hBoot, err := p.Create(ctx, provider.Request{
		Name: "macboot", Autostart: AutostartBoot, AutostartExplicit: true,
	})
	if err != nil {
		t.Fatalf("Create boot: %v", err)
	}
	if bootHits.Load() < 2 {
		t.Errorf("boot autostart did not wait for SSH banner after refused port + EOF (hits=%d)", bootHits.Load())
	}
	// Provider.WaitReady confirms SSH answers and refreshes SSHConfig.
	stale := hBoot
	stale.SSHConfig = ""
	readyHost, err := p.WaitReady(ctx, stale)
	if err != nil {
		t.Fatalf("WaitReady: %v", err)
	}
	if readyHost.SSHConfig != hBoot.SSHConfig {
		t.Errorf("WaitReady SSHConfig = %q, want %q", readyHost.SSHConfig, hBoot.SSHConfig)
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

	origTimeout, origPoll, origProbe := bootWaitTimeout, bootWaitPoll, sshProbeTimeout
	bootWaitTimeout = 150 * time.Millisecond
	bootWaitPoll = 10 * time.Millisecond
	sshProbeTimeout = 40 * time.Millisecond
	t.Cleanup(func() {
		bootWaitTimeout, bootWaitPoll, sshProbeTimeout = origTimeout, origPoll, origProbe
	})

	start := time.Now()
	_, err := waitReady(context.Background(), "hung-vm", "after enabling autostart")
	elapsed := time.Since(start)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "lima_autostart" || ue.Hint == "" {
		t.Fatalf("waitReady(hung list) = %+v, want lima_autostart with Try hint", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("waitReady took %v, did not bound stuck limactl list", elapsed)
	}

	// Running VM whose SSH port refuses connections -> times out with lima_autostart + Try hint.
	refusedPort := closedLoopbackPort(t)
	refusedScript := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = list ]; then printf '{\"name\":\"refused-vm\",\"status\":\"Running\",\"sshAddress\":\"127.0.0.1\",\"sshLocalPort\":%d,\"sshConfigFile\":\"/tmp/nonexistent-ssh-cfg\"}\\n'; fi\n", refusedPort)
	if err := os.WriteFile(filepath.Join(binDir, "limactl"), []byte(refusedScript), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err = waitReady(context.Background(), "refused-vm", "after enabling autostart")
	if !errors.As(err, &ue) || ue.Code != "lima_autostart" || !strings.Contains(ue.Msg, "SSH") || ue.Hint == "" {
		t.Fatalf("waitReady(refused SSH) = %+v, want lima_autostart mentioning SSH with Try hint", err)
	}

	// Running VM whose SSH port accepts TCP but never sends a banner -> bounded timeout + Try hint.
	silentLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var silentWG sync.WaitGroup
	var accepted []net.Conn
	var accMu sync.Mutex
	silentWG.Add(1)
	go func() {
		defer silentWG.Done()
		for {
			c, aerr := silentLn.Accept()
			if aerr != nil {
				return
			}
			accMu.Lock()
			accepted = append(accepted, c)
			accMu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = silentLn.Close()
		silentWG.Wait()
		accMu.Lock()
		for _, c := range accepted {
			_ = c.Close()
		}
		accMu.Unlock()
	})
	silentPort := silentLn.Addr().(*net.TCPAddr).Port
	silentScript := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = list ]; then printf '{\"name\":\"silent-vm\",\"status\":\"Running\",\"sshAddress\":\"127.0.0.1\",\"sshLocalPort\":%d,\"sshConfigFile\":\"/tmp/nonexistent-ssh-cfg\"}\\n'; fi\n", silentPort)
	if err := os.WriteFile(filepath.Join(binDir, "limactl"), []byte(silentScript), 0o755); err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	_, err = waitReady(context.Background(), "silent-vm", "after enabling autostart")
	if !errors.As(err, &ue) || ue.Code != "lima_autostart" || !strings.Contains(ue.Msg, "SSH") || ue.Hint == "" {
		t.Fatalf("waitReady(silent SSH) = %+v, want lima_autostart mentioning SSH with Try hint", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("waitReady(silent SSH) took %v, did not bound hung banner read", time.Since(start))
	}

	// Stale ssh.config port blocks readiness until ssh.config matches sshLocalPort.
	livePort, _ := startFakeSSH(t, 0)
	staleCfg := filepath.Join(t.TempDir(), "ssh.config")
	if err := os.WriteFile(staleCfg, []byte(fmt.Sprintf("Host lima-stale-vm\n  Port %d\n", refusedPort)), 0o600); err != nil {
		t.Fatal(err)
	}
	if sshConfigPortMatch(staleCfg, livePort) {
		t.Fatalf("sshConfigPortMatch returned true for stale port %d vs live port %d", refusedPort, livePort)
	}
	if err := os.WriteFile(staleCfg, []byte(fmt.Sprintf("Host lima-stale-vm\n  Port %d\n", livePort)), 0o600); err != nil {
		t.Fatal(err)
	}
	if !sshConfigPortMatch(staleCfg, livePort) {
		t.Fatalf("sshConfigPortMatch returned false after ssh.config matched port %d", livePort)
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
