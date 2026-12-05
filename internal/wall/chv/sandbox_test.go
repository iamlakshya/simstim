//go:build unix

package chv

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/jail"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

func TestCHRemoteWrapperAndSandboxLifecycle(t *testing.T) {
	dir := shortSockDir(t)
	apiSock := filepath.Join(dir, "vm.vmm")
	vsockSock := filepath.Join(dir, "vm.vsock")
	powerFile := filepath.Join(dir, "power.pressed")
	pidFile := filepath.Join(dir, "vmm.pid")

	// Start a fake vsock listener that answers CONNECT 1024.
	ln, err := net.Listen("unix", vsockSock)
	if err != nil {
		t.Fatalf("listen vsock: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		buf := make([]byte, 32)
		_, _ = c.Read(buf)
		_, _ = io.WriteString(c, "OK 4242\n")
		// Keep open until closed.
		_, _ = io.Copy(io.Discard, c)
		_ = c.Close()
	}()

	// Fake VMM script: writes PID, prints stderr, and exits cleanly once powerFile exists.
	fakeVMM := filepath.Join(dir, "fake-chv")
	vmmScript := fmt.Sprintf(`#!/bin/sh
echo $$ > %q
echo "vmm booting" >&2
while [ ! -f %q ]; do
  sleep 0.02
done
echo "vmm power off" >&2
exit 0
`, pidFile, powerFile)
	if err := os.WriteFile(fakeVMM, []byte(vmmScript), 0o755); err != nil {
		t.Fatalf("write fake vmm: %v", err)
	}

	// Fake ch-remote script: supports info and power-button.
	fakeRemote := filepath.Join(dir, "fake-ch-remote")
	remoteScript := fmt.Sprintf(`#!/bin/sh
case "$3" in
  info)
    echo '{"state":"Running"}'
    ;;
  power-button)
    touch %q
    ;;
  *)
    echo "bad subcommand $3" >&2
    exit 1
    ;;
esac
`, powerFile)
	if err := os.WriteFile(fakeRemote, []byte(remoteScript), 0o755); err != nil {
		t.Fatalf("write fake ch-remote: %v", err)
	}

	// Create a dummy pre-existing vsock listener AFTER Sandbox removes stale sockets:
	// instead, let the fake VMM script itself not own vsock, so use SkipVsock=true OR
	// test Info/PowerButton + Sandbox Stop directly.
	info, err := Info(context.Background(), fakeRemote, apiSock)
	if err != nil || info.State != "Running" {
		t.Fatalf("Info = (%+v, %v), want Running", info, err)
	}

	sb := NewSandbox(SandboxOptions{
		Config: VMConfig{
			VMMPath:      fakeVMM,
			CHRemotePath: fakeRemote,
			APISocket:    apiSock,
			VsockSocket:  filepath.Join(dir, "vm2.vsock"),
			KernelPath:   "/tmp/vmlinux",
			CPUs:         1,
			MemoryBytes:  512 << 20,
			Tools: microvm.DiskVerity{
				Path:       "/tmp/tools.erofs",
				RootHash:   strings.Repeat("a", 64),
				DataBlocks: 16,
			},
		},
		SkipVsock:   true,
		DisableJail: true,
	})

	if _, err := sb.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := sb.Stop(context.Background(), 3*time.Second); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	ex := sb.Wait()
	if ex.Code != 0 || ex.Err != nil {
		t.Fatalf("Wait = %+v, want clean exit 0", ex)
	}
	if !strings.Contains(sb.Stderr(), "vmm power off") {
		t.Errorf("Stderr = %q, want vmm power off", sb.Stderr())
	}
	// Kill after clean Stop/Wait must return nil immediately without signaling a reaped PID.
	if err := sb.Kill(); err != nil {
		t.Fatalf("Kill after clean exit: %v", err)
	}
	if err := sb.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
}

func TestSandboxEarlyExitAndKillAfterExit(t *testing.T) {
	dir := shortSockDir(t)
	fakeVMM := filepath.Join(dir, "fail-chv")
	script := "#!/bin/sh\necho 'vmm fatal error' >&2\nexit 2\n"
	if err := os.WriteFile(fakeVMM, []byte(script), 0o755); err != nil {
		t.Fatalf("write failing vmm: %v", err)
	}
	sb := NewSandbox(SandboxOptions{
		Config: VMConfig{
			VMMPath:     fakeVMM,
			APISocket:   filepath.Join(dir, "e.vmm"),
			VsockSocket: filepath.Join(dir, "e.vsock"),
			KernelPath:  "/tmp/vmlinux",
			CPUs:        1,
			MemoryBytes: 512 << 20,
			Tools: microvm.DiskVerity{
				Path:       "/tmp/tools.erofs",
				RootHash:   strings.Repeat("b", 64),
				DataBlocks: 16,
			},
		},
		BootTimeout:   2 * time.Second,
		VsockInterval: 10 * time.Millisecond,
		DisableJail:   true,
	})
	conn, err := sb.Start(context.Background())
	if conn != nil {
		_ = conn.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "sandbox_boot") {
		t.Fatalf("Start = %v, want sandbox_boot error", err)
	}
	if !strings.Contains(err.Error(), "exit code 2") || !strings.Contains(err.Error(), "vmm fatal error") || !strings.Contains(err.Error(), "supervisor.log") {
		t.Fatalf("Start = %q, want exit code 2, stderr line, and supervisor.log hint", err.Error())
	}
	if ex, ok := sb.ExitStatus(); !ok || ex.Code != 2 {
		t.Fatalf("ExitStatus = (%+v, %v), want (code 2, true)", ex, ok)
	}
	ex := sb.Wait()
	if ex.Code != 2 {
		t.Fatalf("Wait = %+v, want exit code 2", ex)
	}
	if err := sb.Kill(); err != nil {
		t.Fatalf("Kill after early exit: %v", err)
	}
	if err := sb.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
}

func TestTailBufferCapsAtLimit(t *testing.T) {
	tb := microvm.NewTailBuffer(8)
	_, _ = tb.Write([]byte("12345"))
	_, _ = tb.Write([]byte("67890"))
	if got := tb.String(); got != "34567890" {
		t.Fatalf("tail = %q, want 34567890", got)
	}
	_, _ = tb.Write([]byte("abcdefghijkl"))
	if got := tb.String(); got != "efghijkl" {
		t.Fatalf("tail overflow = %q, want efghijkl", got)
	}
}

func TestSandboxJailsWhenBwrapPathEmpty(t *testing.T) {
	dir := shortSockDir(t)
	var gotSpec jail.Spec
	called := false
	orig := jailCommand
	jailCommand = func(_ context.Context, s jail.Spec) (*exec.Cmd, error) {
		called = true
		gotSpec = s
		return nil, errors.New("landlock ABI below 3")
	}
	t.Cleanup(func() { jailCommand = orig })

	sb := NewSandbox(SandboxOptions{
		Config: VMConfig{
			VMMPath:     "/opt/bin/cloud-hypervisor",
			APISocket:   filepath.Join(dir, "vm.vmm"),
			VsockSocket: filepath.Join(dir, "vm.vsock"),
			KernelPath:  "/opt/kernel/vmlinux",
			CPUs:        1,
			MemoryBytes: 512 << 20,
			Tools: microvm.DiskVerity{
				Path:       "/opt/tools/tools.erofs",
				RootHash:   strings.Repeat("c", 64),
				DataBlocks: 16,
			},
		},
		// BwrapPath intentionally empty and DisableJail false: Start must still
		// invoke internal/jail (for fallback or fail-closed refusal), never run unjailed.
		SkipVsock: true,
	})

	_, err := sb.Start(context.Background())
	if !called {
		t.Fatal("Start skipped jailCommand when BwrapPath was empty")
	}
	if err == nil || !strings.Contains(err.Error(), "prepare VMM jail") {
		t.Fatalf("Start err = %v, want sandbox_boot: prepare VMM jail refusal", err)
	}
	if gotSpec.BwrapPath != "" || gotSpec.Seccomp != jail.ProfileVMM || gotSpec.Net != jail.NetNone {
		t.Fatalf("got jail.Spec = %+v, want BwrapPath=\"\" ProfileVMM NetNone", gotSpec)
	}
}

func TestRunCHRemoteCapsOversizedStdout(t *testing.T) {
	dir := shortSockDir(t)
	fakeRemote := filepath.Join(dir, "loud-ch-remote")
	script := "#!/bin/sh\ndd if=/dev/zero bs=1024 count=128 2>/dev/null | tr '\\0' 'A'\n"
	if err := os.WriteFile(fakeRemote, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := runCHRemote(context.Background(), fakeRemote, filepath.Join(dir, "vm.vmm"), "info")
	if err == nil || !strings.Contains(err.Error(), "cap") {
		t.Fatalf("runCHRemote with 128 KiB stdout = %v, want cap error", err)
	}
}

func TestSandboxStopAndShutdownVMMFallbackPromptlyOnCHRemoteFailure(t *testing.T) {
	dir := shortSockDir(t)
	failRemote := filepath.Join(dir, "fail-ch-remote")
	if err := os.WriteFile(failRemote, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Stop falls back immediately to SIGTERM when ch-remote power-button fails.
	vmm1 := filepath.Join(dir, "fake-vmm-term")
	vmmScript := "#!/bin/sh\ntrap 'exit 0' TERM\nwhile true; do sleep 0.05; done\n"
	if err := os.WriteFile(vmm1, []byte(vmmScript), 0o755); err != nil {
		t.Fatal(err)
	}
	sb1 := NewSandbox(SandboxOptions{
		Config: VMConfig{
			VMMPath:      vmm1,
			CHRemotePath: failRemote,
			APISocket:    filepath.Join(dir, "s1.vmm"),
			VsockSocket:  filepath.Join(dir, "s1.vsock"),
			KernelPath:   "/tmp/vmlinux",
			CPUs:         1,
			MemoryBytes:  512 << 20,
			Tools:        microvm.DiskVerity{Path: "/tmp/tools.erofs", RootHash: strings.Repeat("a", 64), DataBlocks: 16},
		},
		DisableJail: true,
		SkipVsock:   true,
	})
	if _, err := sb1.Start(context.Background()); err != nil {
		t.Fatalf("sb1.Start: %v", err)
	}
	start := time.Now()
	if err := sb1.Stop(context.Background(), 4*time.Second); err != nil {
		t.Fatalf("sb1.Stop: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("sb1.Stop waited %v instead of falling back to SIGTERM on failed PowerButton", elapsed)
	}

	// 2. ShutdownVMM calls Kill immediately when CHRemotePath is empty or fails.
	vmm2 := filepath.Join(dir, "fake-vmm-kill")
	if err := os.WriteFile(vmm2, []byte("#!/bin/sh\nwhile true; do sleep 1; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	sb2 := NewSandbox(SandboxOptions{
		Config: VMConfig{
			VMMPath:      vmm2,
			CHRemotePath: failRemote,
			APISocket:    filepath.Join(dir, "s2.vmm"),
			VsockSocket:  filepath.Join(dir, "s2.vsock"),
			KernelPath:   "/tmp/vmlinux",
			CPUs:         1,
			MemoryBytes:  512 << 20,
			Tools:        microvm.DiskVerity{Path: "/tmp/tools.erofs", RootHash: strings.Repeat("a", 64), DataBlocks: 16},
		},
		DisableJail: true,
		SkipVsock:   true,
	})
	if _, err := sb2.Start(context.Background()); err != nil {
		t.Fatalf("sb2.Start: %v", err)
	}
	start2 := time.Now()
	if err := sb2.ShutdownVMM(context.Background()); err != nil {
		t.Fatalf("sb2.ShutdownVMM: %v", err)
	}
	if elapsed := time.Since(start2); elapsed > 2*time.Second {
		t.Fatalf("sb2.ShutdownVMM waited %v instead of killing immediately on failed ch-remote", elapsed)
	}
}

func TestRunCHRemoteTimeoutDoesNotHangOnDescendant(t *testing.T) {
	dir := shortSockDir(t)
	stub := filepath.Join(dir, "hang-ch-remote")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\nsleep 5 &\nsleep 5\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err := runCHRemoteTimeout(context.Background(), 150*time.Millisecond, stub, filepath.Join(dir, "vm.vmm"), "info")
	if err == nil {
		t.Fatal("runCHRemoteTimeout returned nil, want timeout error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("runCHRemoteTimeout waited %v past 150ms timeout due to background descendant", elapsed)
	}
}
