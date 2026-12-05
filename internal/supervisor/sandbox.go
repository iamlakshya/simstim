// Package supervisor is the trusted side of one walled session
// (<helper> supervise <id>). It owns the sandbox, the session's trusted
// manifest, the audit log, alerts, unit memory tracking and the session socket
// (paths.Socket). It never runs, renders or interpolates guest data and never
// inspects or mutates terminal output payloads.
package supervisor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/procrun"
)

// Exit describes how a sandbox process ended.
type Exit = wall.Exit

// Sandbox is the minimal wall boundary contract between the supervisor and a
// sandbox driver (matching spec 5.1's wall.Sandbox).
type Sandbox interface {
	// Start starts the sandbox and returns the supervisor end of the link.
	Start(ctx context.Context) (net.Conn, error)
	// Stop waits up to grace for a clean exit, then kills the sandbox.
	Stop(ctx context.Context, grace time.Duration) error
	// Kill stops the sandbox immediately.
	Kill() error
	// Wait blocks until the sandbox exits and returns how it ended.
	Wait() Exit
	// Destroy removes temporary sandbox runtime files after Wait returns.
	Destroy() error
}

// plainSandbox is the test-only unwalled driver ("plain", spec 5.1). It starts
// `<helper> wall-init` as a direct child with no namespaces, connected via a
// Unix socket pair inherited on fd 3. Neither side opens a network port, and
// the trusted side opens no listener for the guest.
const defaultPlainKillWait = 5 * time.Second

type plainSandbox struct {
	id        string
	helperExe string
	runDir    string

	mu          sync.Mutex
	started     bool
	stoppedPIDs []int
	done        chan struct{}
	exit        Exit
	proc        procrun.ProcessGuard
	killGroupFn func(pid int) error
	killWait    time.Duration
}

// NewPlainSandbox builds a test-only plain driver for session id.
func NewPlainSandbox(id, helperExe, runDir string) Sandbox {
	if runDir == "" {
		runDir = paths.GuestRuntimeDir(id)
	}
	return &plainSandbox{
		id:        id,
		helperExe: helperExe,
		runDir:    runDir,
		done:      make(chan struct{}),
	}
}

func (p *plainSandbox) killGroup(pid int) error {
	if p.killGroupFn != nil {
		return p.killGroupFn(pid)
	}
	if err := syscall.Kill(-pid, syscall.SIGKILL); err != nil {
		return fmt.Errorf("kill process group %d: %w", pid, err)
	}
	return nil
}

func (p *plainSandbox) Start(ctx context.Context) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.started {
		const hint = "Stop the session first."
		return nil, fmt.Errorf("sandbox already started. Try: %s", hint)
	}
	if err := paths.EnsurePrivateDir(p.runDir); err != nil {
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
		return nil, fmt.Errorf("open /dev/null: %w", err)
	}

	cmd := exec.CommandContext(context.WithoutCancel(ctx), p.helperExe, "wall-init")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = devnull, devnull, devnull
	cmd.WaitDelay = procrun.DefaultReapWaitDelay
	cmd.ExtraFiles = []*os.File{guestFile}
	cmd.Env = plainGuestEnv(p.runDir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	startErr := cmd.Start()
	_ = devnull.Close()
	_ = guestFile.Close()
	if startErr != nil {
		_ = hostFile.Close()
		const hint = "Check the host helper installation."
		return nil, fmt.Errorf("start guest init: %w. Try: %s", startErr, hint)
	}

	conn, err := net.FileConn(hostFile)
	_ = hostFile.Close()
	if err != nil {
		_ = p.killGroup(cmd.Process.Pid)
		_ = cmd.Wait()
		return nil, fmt.Errorf("wrap link socket: %w", err)
	}

	p.started = true
	p.proc.SetPID(cmd.Process.Pid)
	go p.reap(cmd)
	return conn, nil
}

func (p *plainSandbox) reap(cmd *exec.Cmd) {
	err := p.proc.Reap(cmd)
	ex := procrun.ExitFrom(err)
	p.mu.Lock()
	p.exit = ex
	p.mu.Unlock()
	close(p.done)
}

func (p *plainSandbox) Stop(ctx context.Context, grace time.Duration) error {
	select {
	case <-p.done:
		return nil
	default:
	}
	p.mu.Lock()
	started := p.started
	p.mu.Unlock()
	if !started {
		return nil
	}
	_, _ = p.proc.WithLivePID(p.done, func(pid int) error {
		return syscall.Kill(pid, syscall.SIGTERM)
	})
	if grace <= 0 {
		grace = 5 * time.Second
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-p.done:
		return nil
	case <-timer.C:
		return p.Kill()
	case <-ctx.Done():
		return p.Kill()
	}
}

func (p *plainSandbox) Kill() error {
	select {
	case <-p.done:
		return nil
	default:
	}
	p.mu.Lock()
	started := p.started
	waitLimit := p.killWait
	p.mu.Unlock()
	if !started {
		return nil
	}
	if waitLimit <= 0 {
		waitLimit = defaultPlainKillWait
	}
	_, killErr := p.proc.WithLivePID(p.done, func(pid int) error {
		return p.killGroup(pid)
	})
	if errors.Is(killErr, syscall.ESRCH) {
		killErr = nil
	}
	timer := time.NewTimer(waitLimit)
	defer timer.Stop()
	select {
	case <-p.done:
		return killErr
	case <-timer.C:
		timeoutErr := fmt.Errorf("plain sandbox process did not exit within %s after SIGKILL", waitLimit)
		return errors.Join(killErr, timeoutErr)
	}
}

func (p *plainSandbox) Wait() Exit {
	<-p.done
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.exit
}

func (p *plainSandbox) Destroy() error {
	if p.runDir == "" {
		return nil
	}
	if err := os.RemoveAll(p.runDir); err != nil {
		return fmt.Errorf("remove guest runtime folder: %w", err)
	}
	return nil
}

func (p *plainSandbox) Freeze(ctx context.Context) error {
	select {
	case <-p.done:
		return errors.New("sandbox has already exited")
	default:
	}
	var stopped []int
	ran, err := p.proc.WithLivePID(p.done, func(pid int) error {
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
	p.mu.Lock()
	p.stoppedPIDs = stopped
	p.mu.Unlock()
	return nil
}

func (p *plainSandbox) Thaw() error {
	p.mu.Lock()
	stopped := slices.Clone(p.stoppedPIDs)
	p.mu.Unlock()
	_, err := p.proc.WithLivePID(p.done, func(pid int) error {
		return wall.ThawProcessTree(pid, stopped)
	})
	if err != nil {
		return err
	}
	p.mu.Lock()
	p.stoppedPIDs = nil
	p.mu.Unlock()
	return nil
}

func plainGuestEnv(runDir string) []string {
	env := []string{
		brand.Env("GUEST_RUN_DIR") + "=" + runDir,
	}
	for _, k := range []string{"PATH", "HOME", "GORACE", "GOCOVERDIR"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}
