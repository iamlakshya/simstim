package none

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall"
)

const maxStderrBytes = 4 << 10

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
	exited      bool
	cmd         *exec.Cmd
	childPID    int
	runDir      string
	stderr      limitedBuffer
	stoppedPIDs []int
	done        chan struct{}
	exit        wall.Exit
}

// NewSandbox builds a Sandbox for spec.
func NewSandbox(spec Spec) *Sandbox {
	return &Sandbox{
		spec: spec,
		done: make(chan struct{}),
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
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return nil, fmt.Errorf("create link socket pair: %w. Try: check open file limits on the host", err)
	}
	syscall.CloseOnExec(fds[0])
	syscall.CloseOnExec(fds[1])
	hostFile := os.NewFile(uintptr(fds[0]), "link-supervisor")
	guestFile := os.NewFile(uintptr(fds[1]), "link-guest")

	devnull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		_ = hostFile.Close()
		_ = guestFile.Close()
		return nil, fmt.Errorf("open /dev/null: %w. Try: check host device permissions", err)
	}

	cmd := exec.CommandContext(context.WithoutCancel(ctx), helperExe, "wall-init", "--wall", DriverName)
	cmd.Stdin = devnull
	cmd.Stdout = devnull
	cmd.Stderr = &s.stderr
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
	s.childPID = cmd.Process.Pid
	s.runDir = runDir
	go s.reap(cmd)
	return conn, nil
}

func (s *Sandbox) reap(cmd *exec.Cmd) {
	err := cmd.Wait()
	ex := exitFrom(err)
	s.mu.Lock()
	s.exit = ex
	s.exited = true
	s.childPID = 0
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
	if !s.started || s.exited || s.cmd == nil || s.cmd.Process == nil {
		s.mu.Unlock()
		return nil
	}
	cmd := s.cmd
	s.mu.Unlock()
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
	if !s.started || s.exited || s.childPID <= 0 {
		started := s.started
		s.mu.Unlock()
		if started {
			<-s.done
		}
		return nil
	}
	pid := s.childPID
	s.mu.Unlock()
	wall.KillProcessTree(pid)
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
	if !s.started || s.exited || s.childPID <= 0 {
		s.mu.Unlock()
		return errors.New("sandbox has already exited")
	}
	pid := s.childPID
	s.mu.Unlock()
	stopped, err := wall.FreezeProcessTree(ctx, pid)
	if err != nil {
		return err
	}
	s.mu.Lock()
	if !s.exited {
		s.stoppedPIDs = stopped
	}
	s.mu.Unlock()
	return nil
}

// Thaw resumes guest init and its descendants via SIGCONT.
func (s *Sandbox) Thaw() error {
	s.mu.Lock()
	stopped := s.stoppedPIDs
	s.stoppedPIDs = nil
	exited := s.exited
	pid := s.childPID
	s.mu.Unlock()
	if exited || pid <= 0 {
		return nil
	}
	return wall.ThawProcessTree(pid, stopped)
}

// ChildPID returns the guest init process ID, or 0 before Start.
func (s *Sandbox) ChildPID() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.childPID
}

// Stderr returns bounded stderr captured from guest init for diagnostics.
func (s *Sandbox) Stderr() string {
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

func exitFrom(err error) wall.Exit {
	if err == nil {
		return wall.Exit{}
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		return wall.Exit{Code: 1, Err: err}
	}
	if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return wall.Exit{Code: 128 + int(ws.Signal()), Signal: ws.Signal().String(), Err: err}
	}
	return wall.Exit{Code: ee.ExitCode(), Err: err}
}

type limitedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rem := maxStderrBytes - b.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			_, _ = b.buf.Write(p[:rem])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
