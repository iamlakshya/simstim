//go:build linux

package guest

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestShouldRunMicroVMDisambiguation(t *testing.T) {
	cases := []struct {
		name         string
		pid          int
		arg0         string
		args         []string
		linkIsSocket bool
		wantHandled  bool
		wantSelfTest bool
	}{
		{
			name:         "self-test flag always enters microvm self-test",
			pid:          42,
			arg0:         "/usr/bin/helper",
			args:         []string{"--self-test"},
			linkIsSocket: false,
			wantHandled:  true,
			wantSelfTest: true,
		},
		{
			name:         "microvm PID 1 /init with no link socket enters microvm",
			pid:          1,
			arg0:         "/init",
			args:         nil,
			linkIsSocket: false,
			wantHandled:  true,
			wantSelfTest: false,
		},
		{
			name:         "gVisor or bwrap PID 1 with inherited link socket stays on linkFD",
			pid:          1,
			arg0:         "/run/helper/host",
			args:         nil,
			linkIsSocket: true,
			wantHandled:  false,
			wantSelfTest: false,
		},
		{
			name:         "PID 1 named /init with inherited link socket still stays on linkFD",
			pid:          1,
			arg0:         "/init",
			args:         nil,
			linkIsSocket: true,
			wantHandled:  false,
			wantSelfTest: false,
		},
		{
			name:         "PID 1 with non-init argv0 and no socket does not hijack into microvm",
			pid:          1,
			arg0:         "/run/helper/host",
			args:         nil,
			linkIsSocket: false,
			wantHandled:  false,
			wantSelfTest: false,
		},
		{
			name:         "non-PID-1 /init does not enter microvm",
			pid:          2,
			arg0:         "/init",
			args:         nil,
			linkIsSocket: false,
			wantHandled:  false,
			wantSelfTest: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			handled, selfTest := shouldRunMicroVM(tc.pid, tc.arg0, tc.args, tc.linkIsSocket)
			if handled != tc.wantHandled || selfTest != tc.wantSelfTest {
				t.Fatalf("shouldRunMicroVM(%d, %q, %v, %v) = (%v, %v), want (%v, %v)",
					tc.pid, tc.arg0, tc.args, tc.linkIsSocket, handled, selfTest, tc.wantHandled, tc.wantSelfTest)
			}
		})
	}
}

func TestIsSocketFD(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("Socketpair: %v", err)
	}
	defer func() {
		_ = unix.Close(fds[0])
		_ = unix.Close(fds[1])
	}()
	if !isSocketFD(fds[0]) {
		t.Errorf("isSocketFD(socketpair) = false, want true")
	}

	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer pr.Close()
	defer pw.Close()
	if isSocketFD(int(pr.Fd())) {
		t.Errorf("isSocketFD(pipe) = true, want false")
	}
}

func TestConfigureGuestCgroupsAndCap(t *testing.T) {
	memMax, memHigh := computeAgentMemoryCap(512 << 20)
	if memMax != (512-64)<<20 || memHigh >= memMax || memHigh <= 0 {
		t.Fatalf("computeAgentMemoryCap(512MiB) = (%d, %d)", memMax, memHigh)
	}
	bigMax, bigHigh := computeAgentMemoryCap(4 << 30)
	if bigMax != (4<<30)-(256<<20) || bigHigh >= bigMax {
		t.Fatalf("computeAgentMemoryCap(4GiB) = (%d, %d)", bigMax, bigHigh)
	}
	if zMax, zHigh := computeAgentMemoryCap(64 << 20); zMax != 0 || zHigh != 0 {
		t.Fatalf("computeAgentMemoryCap(64MiB) = (%d, %d), want (0, 0)", zMax, zHigh)
	}

	root := t.TempDir()
	meminfo := filepath.Join(t.TempDir(), "meminfo")
	if err := os.WriteFile(meminfo, []byte("MemTotal:        524288 kB\nMemAvailable:    400000 kB\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	agentDir, err := configureGuestCgroups(root, meminfo, 1)
	if err != nil {
		t.Fatalf("configureGuestCgroups: %v", err)
	}
	if agentDir != filepath.Join(root, "agent") {
		t.Fatalf("agentDir = %q, want %q", agentDir, filepath.Join(root, "agent"))
	}
	sc, err := os.ReadFile(filepath.Join(root, "cgroup.subtree_control"))
	if err != nil || strings.TrimSpace(string(sc)) != "+memory" {
		t.Fatalf("subtree_control = %q, err=%v", sc, err)
	}
	initProcs, err := os.ReadFile(filepath.Join(root, "init", "cgroup.procs"))
	if err != nil || strings.TrimSpace(string(initProcs)) != "1" {
		t.Fatalf("init/cgroup.procs = %q, err=%v", initProcs, err)
	}
	maxRaw, err := os.ReadFile(filepath.Join(agentDir, "memory.max"))
	if err != nil {
		t.Fatalf("read memory.max: %v", err)
	}
	gotMax, err := strconv.ParseInt(strings.TrimSpace(string(maxRaw)), 10, 64)
	if err != nil || gotMax != memMax {
		t.Fatalf("memory.max = %q (%d), want %d", maxRaw, gotMax, memMax)
	}
	if err := os.WriteFile(filepath.Join(agentDir, "memory.events"), []byte("oom_kill 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sample, ok := readGuestMem(meminfo, agentDir)
	if !ok || sample.OOMKills != 2 {
		t.Fatalf("readGuestMem(agentDir) = (%+v, %v), want OOMKills=2", sample, ok)
	}
}

func TestConfigureGuestCgroupsEnablesPidsMax(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "cgroup.controllers"), []byte("cpuset cpu io memory pids\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	meminfo := filepath.Join(t.TempDir(), "meminfo")
	if err := os.WriteFile(meminfo, []byte("MemTotal:        524288 kB\nMemAvailable:    400000 kB\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	agentDir, err := configureGuestCgroups(root, meminfo, 1)
	if err != nil {
		t.Fatalf("configureGuestCgroups: %v", err)
	}
	pidsRaw, err := os.ReadFile(filepath.Join(agentDir, "pids.max"))
	if err != nil || strings.TrimSpace(string(pidsRaw)) != "4096" {
		t.Fatalf("agent/pids.max = %q (err=%v), want 4096", pidsRaw, err)
	}
	// Fake non-cgroup2 temp dirs must not return a cgroup FD (so tests cleanly
	// fall back to writing cgroup.procs).
	fd, closeFD := openAgentCgroupFD(agentDir)
	defer closeFD()
	if fd >= 0 {
		t.Fatalf("openAgentCgroupFD(tempdir) = %d, want -1", fd)
	}
}

func TestAccept4NoEINTRRetries(t *testing.T) {
	calls := 0
	nfd, remote, err := accept4NoEINTRWith(7, func(fd, flags int) (int, unix.Sockaddr, error) {
		calls++
		if fd != 7 || flags != unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC {
			t.Fatalf("unexpected args (%d, %d)", fd, flags)
		}
		if calls < 3 {
			return -1, nil, unix.EINTR
		}
		return 42, &unix.SockaddrVM{CID: 2, Port: 1024}, nil
	})
	if err != nil || nfd != 42 || calls != 3 {
		t.Fatalf("accept4NoEINTRWith = (%d, %v, %v) after %d calls, want (42, vm, nil) after 3", nfd, remote, err, calls)
	}

	calls = 0
	_, _, err = accept4NoEINTRWith(7, func(int, int) (int, unix.Sockaddr, error) {
		calls++
		return -1, nil, unix.EAGAIN
	})
	if !errors.Is(err, unix.EAGAIN) || calls != 1 {
		t.Fatalf("EAGAIN returned (%v) after %d calls, want EAGAIN after 1", err, calls)
	}
}

func TestSetupMicroVMCgroupsFailsClosedWithUserRoot(t *testing.T) {
	orig := configureGuestCgroupsFn
	t.Cleanup(func() { configureGuestCgroupsFn = orig })

	injected := errors.New("cgroup2 unavailable")
	configureGuestCgroupsFn = func(string, string, int) (string, error) {
		return "", injected
	}

	if _, err := setupMicroVMCgroups(true); !errors.Is(err, injected) {
		t.Fatalf("setupMicroVMCgroups(hasUserRoot=true) = %v, want %v", err, injected)
	}
	if dir, err := setupMicroVMCgroups(false); err != nil || dir != "" {
		t.Fatalf("setupMicroVMCgroups(hasUserRoot=false) = (%q, %v), want (\"\", nil)", dir, err)
	}
}

type noopAgentOpener struct{}

func (noopAgentOpener) OpenAgent(context.Context) (*link.Stream, error) {
	return nil, errors.New("unused")
}

func TestMicroVMOwnershipAndDockerActivatorErrorsPropagate(t *testing.T) {
	origEUID := currentEUID
	origChown := chownPathFn
	origCgroups := configureGuestCgroupsFn
	origRunDir := microVMRunDirFn
	origFindDockerd := findDockerdFn
	origStartDocker := startDockerActivatorFn
	t.Cleanup(func() {
		currentEUID = origEUID
		chownPathFn = origChown
		configureGuestCgroupsFn = origCgroups
		microVMRunDirFn = origRunDir
		findDockerdFn = origFindDockerd
		startDockerActivatorFn = origStartDocker
	})

	currentEUID = func() int { return 0 }
	chownSentinel := errors.New("simulated EPERM chown")
	chownPathFn = func(string, int, int) error { return chownSentinel }

	// 1. chownMicroVMDir propagates os.Chown errors.
	if err := chownMicroVMDir(filepath.Join(t.TempDir(), "run"), 0, 0, 0o755); !errors.Is(err, chownSentinel) {
		t.Fatalf("chownMicroVMDir = %v, want %v", err, chownSentinel)
	}

	// 2. startDockerActivator propagates os.Chown errors and cleans up the socket.
	sockDir := testhome.TempDir(t, "dk")
	fakeDockerd := filepath.Join(sockDir, "dockerd")
	if err := os.WriteFile(fakeDockerd, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	dockerSock := filepath.Join(sockDir, "docker.sock")
	if _, err := startDockerActivator(t.Context(), dockerOptions{
		DockerdPath: fakeDockerd,
		PublicSock:  dockerSock,
		DockerGID:   999,
	}); !errors.Is(err, chownSentinel) {
		t.Fatalf("startDockerActivator = %v, want %v", err, chownSentinel)
	}
	if _, err := os.Stat(dockerSock); !os.IsNotExist(err) {
		t.Fatalf("docker socket left behind after chown error: stat err = %v", err)
	}

	// 3. ListenSSHAgent propagates os.Chown errors and cleans up the socket.
	agentSock := filepath.Join(sockDir, "ssh-agent.sock")
	if _, err := ListenSSHAgent(t.Context(), noopAgentOpener{}, agentSock, true); !errors.Is(err, chownSentinel) {
		t.Fatalf("ListenSSHAgent = %v, want %v", err, chownSentinel)
	}
	if _, err := os.Stat(agentSock); !os.IsNotExist(err) {
		t.Fatalf("ssh-agent socket left behind after chown error: stat err = %v", err)
	}

	// 4. startMicroVMRuntime fails closed with hasUserRoot=true on both runtime
	// directory chown failure and Docker activator startup failure.
	configureGuestCgroupsFn = func(string, string, int) (string, error) { return "/cg/agent", nil }
	microVMRunDirFn = func() string { return filepath.Join(t.TempDir(), "run") }
	if _, _, _, err := startMicroVMRuntime(vmBootConfig{}, vmMountState{hasUserRoot: true}, 0); !errors.Is(err, chownSentinel) {
		t.Fatalf("startMicroVMRuntime(chown fail) = %v, want %v", err, chownSentinel)
	}

	chownPathFn = func(string, int, int) error { return nil }
	dockerErr := errors.New("docker listen failed")
	findDockerdFn = func(...string) string { return "/usr/bin/dockerd" }
	startDockerActivatorFn = func(context.Context, dockerOptions) (*dockerManager, error) { return nil, dockerErr }
	if _, _, _, err := startMicroVMRuntime(vmBootConfig{Docker: true}, vmMountState{hasUserRoot: true}, 999); !errors.Is(err, dockerErr) {
		t.Fatalf("startMicroVMRuntime(docker fail) = %v, want %v", err, dockerErr)
	}
}
