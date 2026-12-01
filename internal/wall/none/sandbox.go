package none

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/procrun"
)

const maxStderrBytes = 4 << 10

// stderrWaitDelay bounds how long cmd.Wait waits for descendants to close the
// inherited stderr pipe after guest init itself has exited.
var stderrWaitDelay = 2 * time.Second

// Spec holds the minimal parameters needed to start guest init in unwalled mode.
type Spec struct {
	SessionID string `json:"session_id"`
	HelperExe string `json:"helper_exe,omitempty"`
	RunDir    string `json:"run_dir,omitempty"`
}

// Sandbox runs `<helper> wall-init --wall none` as a direct child of the
// supervisor in the same namespaces, with no Landlock or seccomp filter and
// with one end of a Unix socket pair on fd 3 (isolation spec 21.6).
type Sandbox struct {
	spec Spec

	mu          sync.Mutex
	started     bool
	cmd         *exec.Cmd
	pgid        int
	runDir      string
	stderr      *procrun.BoundedBuffer
	stoppedPIDs []int
	done        chan struct{}
	exit        wall.Exit
	proc        procrun.ProcessGuard
}

// NewSandbox builds a Sandbox for spec.
func NewSandbox(spec Spec) *Sandbox {
	return &Sandbox{
		spec:   spec,
		stderr: procrun.NewBoundedBuffer(maxStderrBytes),
		done:   make(chan struct{}),
	}
}

// Start launches `<helper> wall-init --wall none` with one end of a socket pair
// on fd 3 and returns the supervisor end as a net.Conn.
func (s *Sandbox) Start(ctx context.Context) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return nil, errors.New("sandbox already started. Try: stop the session first")
	}
	if s.stderr == nil {
		s.stderr = procrun.NewBoundedBuffer(maxStderrBytes)
	}
	helperExe := strings.TrimSpace(s.spec.HelperExe)
	if helperExe == "" {
		var err error
		helperExe, err = os.Executable()
		if err != nil {
			return nil, fmt.Errorf("locate host helper: %w. Try: check the host helper installation", err)
		}
	}
	runDir := strings.TrimSpace(s.spec.RunDir)
	if runDir == "" {
		if strings.TrimSpace(s.spec.SessionID) == "" {
			return nil, errors.New("none wall: session ID or runDir is required. Try: start sessions through the host helper")
		}
		runDir = paths.GuestRuntimeDir(s.spec.SessionID)
	}
	if err := paths.EnsurePrivateDir(runDir); err != nil {
		return nil, err
	}
	hostFile, guestFile, err := procrun.SocketpairCLOEXEC()
	if err != nil {
		return nil, err
	}

	devnull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		_ = hostFile.Close()
		_ = guestFile.Close()
		return nil, fmt.Errorf("open /dev/null: %w. Try: check host device permissions", err)
	}

	cmd := exec.CommandContext(context.WithoutCancel(ctx), helperExe, "wall-init", "--wall", DriverName)
	cmd.Stdin = devnull
	cmd.Stdout = devnull
	cmd.Stderr = s.stderr
	cmd.WaitDelay = stderrWaitDelay
	cmd.ExtraFiles = []*os.File{guestFile}
	cmd.Env = guestInitEnv(runDir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	startErr := cmd.Start()
	_ = devnull.Close()
	_ = guestFile.Close()
	if startErr != nil {
		_ = hostFile.Close()
		return nil, fmt.Errorf("start guest init: %w. Try: check the host helper installation", startErr)
	}

	conn, err := net.FileConn(hostFile)
	_ = hostFile.Close()
	if err != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
		return nil, fmt.Errorf("wrap link socket: %w. Try: start the session again", err)
	}

	s.started = true
	s.cmd = cmd
	s.pgid = cmd.Process.Pid
	s.proc.SetPID(cmd.Process.Pid)
	s.runDir = runDir
	go s.reap(cmd)
	return conn, nil
}

func (s *Sandbox) reap(cmd *exec.Cmd) {
	err := s.proc.Reap(cmd)
	ex := procrun.ExitFrom(err)
	s.mu.Lock()
	s.exit = ex
	s.cmd = nil
	s.pgid = 0
	s.mu.Unlock()
	close(s.done)
}

// Stop sends SIGTERM to guest init and waits up to grace before calling Kill.
func (s *Sandbox) Stop(ctx context.Context, grace time.Duration) error {
	select {
	case <-s.done:
		return nil
	default:
	}
	s.mu.Lock()
	cmd := s.cmd
	s.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	if grace <= 0 {
		grace = 5 * time.Second
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-s.done:
		return nil
	case <-timer.C:
		return s.Kill()
	case <-ctx.Done():
		return s.Kill()
	}
}

// Kill sends SIGKILL to guest init, its descendants, and their process groups,
// then waits for guest init to exit.
func (s *Sandbox) Kill() error {
	select {
	case <-s.done:
		return nil
	default:
	}
	s.mu.Lock()
	started := s.started
	s.mu.Unlock()
	if !started {
		return nil
	}
	ran, _ := s.proc.WithLivePID(s.done, func(pid int) error {
		wall.KillProcessTree(pid)
		return nil
	})
	if !ran {
		// Guest init may have exited while a descendant in its process group
		// still holds stderr open, keeping cmd.Wait blocked. Signal the process
		// group while s.pgid is still owned (before reap completes cmd.Wait).
		s.mu.Lock()
		pgid := s.pgid
		if pgid > 1 && pgid != syscall.Getpgrp() {
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
		}
		s.mu.Unlock()
	}
	<-s.done
	return nil
}

// Wait blocks until guest init exits and returns how it ended.
func (s *Sandbox) Wait() wall.Exit {
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.exit
}

// Destroy removes the guest runtime socket folder after Wait returns.
func (s *Sandbox) Destroy() error {
	s.mu.Lock()
	runDir := s.runDir
	if runDir == "" {
		runDir = strings.TrimSpace(s.spec.RunDir)
	}
	s.mu.Unlock()
	if runDir == "" {
		return nil
	}
	if err := os.RemoveAll(runDir); err != nil {
		return fmt.Errorf("remove guest runtime folder: %w. Try: remove %s manually", err, runDir)
	}
	return nil
}

// Abilities reports optional capabilities of the none sandbox. Freezing the
// process tree needs Linux, as for the other drivers.
func (*Sandbox) Abilities() wall.Abilities {
	return wall.Abilities{Freeze: runtime.GOOS == "linux"}
}

// Freeze stops guest init and its descendants via SIGSTOP.
func (s *Sandbox) Freeze(ctx context.Context) error {
	select {
	case <-s.done:
		return errors.New("sandbox has already exited")
	default:
	}
	s.mu.Lock()
	started := s.started
	s.mu.Unlock()
	if !started {
		return errors.New("sandbox has already exited")
	}
	var stopped []int
	ran, err := s.proc.WithLivePID(s.done, func(pid int) error {
		var ferr error
		stopped, ferr = wall.FreezeProcessTree(ctx, pid)
		return ferr
	})
	if err != nil {
		return err
	}
	if !ran {
		return errors.New("sandbox has already exited")
	}
	s.mu.Lock()
	s.stoppedPIDs = stopped
	s.mu.Unlock()
	return nil
}

// Thaw resumes guest init and its descendants via SIGCONT.
func (s *Sandbox) Thaw() error {
	s.mu.Lock()
	stopped := slices.Clone(s.stoppedPIDs)
	s.mu.Unlock()
	_, err := s.proc.WithLivePID(s.done, func(pid int) error {
		return wall.ThawProcessTree(pid, stopped)
	})
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.stoppedPIDs = nil
	s.mu.Unlock()
	return nil
}

// ChildPID returns the guest init process ID, or 0 before Start or after exit.
func (s *Sandbox) ChildPID() int {
	return s.proc.PID()
}

// Stderr returns bounded stderr captured from guest init for diagnostics.
func (s *Sandbox) Stderr() string {
	if s.stderr == nil {
		return ""
	}
	return strings.TrimSpace(s.stderr.String())
}

func guestInitEnv(runDir string) []string {
	env := []string{
		brand.Env("GUEST_RUN_DIR") + "=" + runDir,
	}
	for _, k := range []string{
		"PATH", "HOME", "TMPDIR",
		"XDG_STATE_HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR",
		"GORACE", "GOCOVERDIR",
	} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}
