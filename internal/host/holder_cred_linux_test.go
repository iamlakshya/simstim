//go:build linux

package host

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/pty"
)

func TestAllThreadsNoNewPrivs(t *testing.T) {
	if os.Getenv("TEST_ALL_THREADS_NNP") == "1" {
		const extraThreads = 4
		ready := make(chan struct{}, extraThreads)
		release := make(chan struct{})
		var wg sync.WaitGroup
		for range extraThreads {
			wg.Add(1)
			go func() {
				defer wg.Done()
				runtime.LockOSThread()
				defer runtime.UnlockOSThread()
				ready <- struct{}{}
				<-release
			}()
		}
		for range extraThreads {
			<-ready
		}
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if err := setHolderNoNewPrivs(); err != nil {
			close(release)
			wg.Wait()
			t.Fatalf("setHolderNoNewPrivs: %v", err)
		}
		if holderTestCGOEnabled {
			// Under -race (cgo), Go's AllThreadsSyscall6 returns ENOTSUP and
			// falls back to unix.Prctl on the calling thread.
			statusPath := fmt.Sprintf("/proc/self/task/%d/status", unix.Gettid())
			b, err := os.ReadFile(statusPath)
			close(release)
			wg.Wait()
			if err != nil {
				t.Fatalf("read %s: %v", statusPath, err)
			}
			if !strings.Contains(string(b), "NoNewPrivs:\t1") {
				t.Fatalf("calling thread missing NoNewPrivs:\\t1:\n%s", string(b))
			}
			return
		}
		tasks, err := os.ReadDir("/proc/self/task")
		if err != nil {
			close(release)
			wg.Wait()
			t.Fatalf("read /proc/self/task: %v", err)
		}
		if len(tasks) < extraThreads+1 {
			close(release)
			wg.Wait()
			t.Fatalf("expected at least %d OS threads, saw %d", extraThreads+1, len(tasks))
		}
		for _, de := range tasks {
			b, err := os.ReadFile(filepath.Join("/proc/self/task", de.Name(), "status"))
			if err != nil {
				continue
			}
			if !strings.Contains(string(b), "NoNewPrivs:\t1") {
				close(release)
				wg.Wait()
				t.Fatalf("thread %s missing NoNewPrivs:\\t1:\n%s", de.Name(), string(b))
			}
		}
		close(release)
		wg.Wait()
		return
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestAllThreadsNoNewPrivs$")
	cmd.Env = append(os.Environ(), "TEST_ALL_THREADS_NNP=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("subprocess failed: %v\n%s", err, string(out))
	}
}

func TestPlaceGuestAgentInCgroupWritesProcs(t *testing.T) {
	dir := t.TempDir()
	procs := filepath.Join(dir, "cgroup.procs")
	if err := placeGuestAgentInCgroup(4242, &guestConfig{agentCgroup: dir}); err != nil {
		t.Fatalf("placeGuestAgentInCgroup: %v", err)
	}
	b, err := os.ReadFile(procs)
	if err != nil {
		t.Fatalf("read cgroup.procs: %v", err)
	}
	if got := strings.TrimSpace(string(b)); got != "4242" {
		t.Fatalf("cgroup.procs = %q, want %q", got, "4242")
	}
}

func TestIsCgroupFDUnsupported(t *testing.T) {
	wantTrue := []error{
		syscall.ENOSYS,
		syscall.EINVAL,
		syscall.EOPNOTSUPP,
		fmt.Errorf("clone3 failed: %w", syscall.ENOSYS),
		fmt.Errorf("clone3 failed: %w", syscall.EINVAL),
		fmt.Errorf("clone3 failed: %w", syscall.EOPNOTSUPP),
	}
	for _, err := range wantTrue {
		if !IsCgroupFDUnsupported(err) {
			t.Errorf("IsCgroupFDUnsupported(%v) = false, want true", err)
		}
	}

	wantFalse := []error{
		nil,
		errors.New("generic failure"),
		syscall.EAGAIN,
		syscall.ENOMEM,
		syscall.ENOENT,
		syscall.EACCES,
		syscall.EPERM,
		syscall.ENOEXEC,
		fmt.Errorf("pids.max hit: %w", syscall.EAGAIN),
	}
	for _, err := range wantFalse {
		if IsCgroupFDUnsupported(err) {
			t.Errorf("IsCgroupFDUnsupported(%v) = true, want false", err)
		}
	}
}

func TestCgroupFDPipeAndPTYFallback(t *testing.T) {
	t.Run("pty does not fall back on EAGAIN", func(t *testing.T) {
		orig := startExecCmd
		t.Cleanup(func() { startExecCmd = orig })
		startExecCmd = func(c *exec.Cmd) error {
			if c.SysProcAttr != nil && c.SysProcAttr.UseCgroupFD {
				return syscall.EAGAIN
			}
			t.Fatal("unexpected fallback start on EAGAIN")
			return nil
		}
		rebuilt := false
		cmd := exec.Command("/bin/true")
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: 99}
		_, _, err := startSSHExecPTY(cmd, &pty.Winsize{Cols: 80, Rows: 24}, func() *exec.Cmd {
			rebuilt = true
			return exec.Command("/bin/true")
		})
		if !errors.Is(err, syscall.EAGAIN) {
			t.Fatalf("startSSHExecPTY err = %v, want EAGAIN", err)
		}
		if rebuilt {
			t.Fatal("rebuildNoCgroup called on EAGAIN")
		}
	})

	t.Run("pipe does not fall back on EAGAIN", func(t *testing.T) {
		orig := startExecCmd
		t.Cleanup(func() { startExecCmd = orig })
		startExecCmd = func(c *exec.Cmd) error {
			if c.SysProcAttr != nil && c.SysProcAttr.UseCgroupFD {
				return syscall.EAGAIN
			}
			t.Fatal("unexpected fallback start on EAGAIN")
			return nil
		}
		rebuilt := false
		cmd := exec.Command("/bin/true")
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: 99}
		_, _, _, _, err := startSSHExecPipe(cmd, func() *exec.Cmd {
			rebuilt = true
			return exec.Command("/bin/true")
		})
		if !errors.Is(err, syscall.EAGAIN) {
			t.Fatalf("startSSHExecPipe err = %v, want EAGAIN", err)
		}
		if rebuilt {
			t.Fatal("rebuildNoCgroup called on EAGAIN")
		}
	})

	t.Run("pty fallback on ENOSYS preserves context cancellation", func(t *testing.T) {
		orig := startExecCmd
		t.Cleanup(func() { startExecCmd = orig })
		startExecCmd = func(c *exec.Cmd) error {
			if c.SysProcAttr != nil && c.SysProcAttr.UseCgroupFD {
				return syscall.ENOSYS
			}
			return c.Start()
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		build := func(useCG bool) *exec.Cmd {
			c := exec.CommandContext(ctx, "/bin/sleep", "30")
			if useCG {
				c.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: 99}
			}
			return c
		}
		ptmx, started, err := startSSHExecPTY(build(true), &pty.Winsize{Cols: 80, Rows: 24}, func() *exec.Cmd {
			return build(false)
		})
		if err != nil {
			t.Fatalf("startSSHExecPTY fallback: %v", err)
		}
		defer ptmx.Close()
		cancel()
		waitCh := make(chan error, 1)
		go func() { waitCh <- started.Wait() }()
		select {
		case <-waitCh:
		case <-time.After(5 * time.Second):
			_ = started.Process.Kill()
			t.Fatal("retried PTY command ignored context cancellation")
		}
	})

	t.Run("pty fallback propagates retry error instead of stale ENOSYS", func(t *testing.T) {
		orig := startExecCmd
		t.Cleanup(func() { startExecCmd = orig })
		startExecCmd = func(c *exec.Cmd) error {
			if c.SysProcAttr != nil && c.SysProcAttr.UseCgroupFD {
				return syscall.ENOSYS
			}
			return syscall.ENOENT
		}
		cmd := exec.Command("/bin/true")
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: 99}
		_, _, err := startSSHExecPTY(cmd, &pty.Winsize{Cols: 80, Rows: 24}, func() *exec.Cmd {
			return exec.Command("/bin/true")
		})
		if !errors.Is(err, syscall.ENOENT) {
			t.Fatalf("startSSHExecPTY err = %v, want ENOENT (retry error)", err)
		}
	})

	t.Run("pipe fallback on EOPNOTSUPP preserves context cancellation and fresh pipes", func(t *testing.T) {
		orig := startExecCmd
		t.Cleanup(func() { startExecCmd = orig })
		startExecCmd = func(c *exec.Cmd) error {
			if c.SysProcAttr != nil && c.SysProcAttr.UseCgroupFD {
				return syscall.EOPNOTSUPP
			}
			return c.Start()
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		build := func(useCG bool) *exec.Cmd {
			c := exec.CommandContext(ctx, "/bin/sh", "-c", "echo fallback-ok; exec sleep 30")
			if useCG {
				c.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: 99}
			}
			return c
		}
		started, stdin, stdout, stderr, err := startSSHExecPipe(build(true), func() *exec.Cmd {
			return build(false)
		})
		if err != nil {
			t.Fatalf("startSSHExecPipe fallback: %v", err)
		}
		defer stdin.Close()
		defer stdout.Close()
		defer stderr.Close()
		line, err := bufio.NewReader(stdout).ReadString('\n')
		if err != nil || strings.TrimSpace(line) != "fallback-ok" {
			t.Fatalf("retried stdout = %q (err=%v), want fallback-ok", line, err)
		}
		cancel()
		waitCh := make(chan error, 1)
		go func() { waitCh <- started.Wait() }()
		select {
		case <-waitCh:
		case <-time.After(5 * time.Second):
			_ = started.Process.Kill()
			t.Fatal("retried pipe command ignored context cancellation")
		}
	})

	t.Run("pipe fallback propagates retry error instead of stale EOPNOTSUPP", func(t *testing.T) {
		orig := startExecCmd
		t.Cleanup(func() { startExecCmd = orig })
		startExecCmd = func(c *exec.Cmd) error {
			if c.SysProcAttr != nil && c.SysProcAttr.UseCgroupFD {
				return syscall.EOPNOTSUPP
			}
			return syscall.EACCES
		}
		cmd := exec.Command("/bin/true")
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: 99}
		_, _, _, _, err := startSSHExecPipe(cmd, func() *exec.Cmd {
			return exec.Command("/bin/true")
		})
		if !errors.Is(err, syscall.EACCES) {
			t.Fatalf("startSSHExecPipe err = %v, want EACCES (retry error)", err)
		}
	})
}

func TestOpenCgroupV2FDTempDirAndIdempotentClose(t *testing.T) {
	fd, closeFn := OpenCgroupV2FD(t.TempDir())
	if fd >= 0 {
		t.Fatalf("OpenCgroupV2FD(tempdir) = %d, want -1", fd)
	}
	closeFn()
	closeFn()
}
