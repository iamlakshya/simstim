//go:build linux

package process

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/procrun"
)

// Sandbox runs one session's guest init inside bubblewrap with new user, mount,
// PID, IPC, UTS, cgroup and (unless ShareNet) network namespaces, plus seccomp
// and Landlock confinement.
type Sandbox struct {
	spec Spec

	mu          sync.Mutex
	started     bool
	cmd         *exec.Cmd
	cgroup      procrun.CgroupController
	stoppedPIDs []int
	done        chan struct{}
	exit        wall.Exit
	proc        procrun.ProcessGuard
	stderr      procrun.BoundedBuffer
}

// NewSandbox creates an unstarted bubblewrap process-wall sandbox for spec.
func NewSandbox(spec Spec) *Sandbox {
	return &Sandbox{
		spec: spec,
		done: make(chan struct{}),
	}
}

// Start launches bubblewrap and returns the supervisor end of the internal/link
// Unix socketpair. The guest init inherits the other end on fd 3.
func (s *Sandbox) Start(ctx context.Context) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return nil, errors.New("sandbox already started. Try: stop the session first")
	}

	spec := s.spec
	if !spec.DisableUserNS {
		spec.DisableUserNS = supportsDisableUserNS(ctx, spec.BwrapPath)
	}
	plan, err := BuildPlan(spec)
	if err != nil {
		return nil, err
	}
	for _, dir := range plan.StatePaths {
		if err := paths.EnsurePrivateDir(dir); err != nil {
			return nil, fmt.Errorf("prepare session state folder %s: %w", dir, err)
		}
	}
	for _, dir := range plan.CachePaths {
		if err := paths.EnsurePrivateDir(dir); err != nil {
			return nil, fmt.Errorf("prepare session cache folder %s: %w", dir, err)
		}
	}

	seccompBytes, err := SeccompBPF()
	if err != nil {
		return nil, err
	}

	hostFile, guestFile, err := procrun.SocketpairCLOEXEC()
	if err != nil {
		return nil, err
	}

	extraFiles := make([]*os.File, 0, 2+len(plan.BindData))
	extraFiles = append(extraFiles, guestFile)
	closeExtras := func() {
		for _, f := range extraFiles {
			_ = f.Close()
		}
	}

	secFile, err := memFile("seccomp-bpf", seccompBytes)
	if err != nil {
		_ = hostFile.Close()
		closeExtras()
		return nil, fmt.Errorf("stage seccomp filter: %w", err)
	}
	extraFiles = append(extraFiles, secFile)

	for _, bd := range plan.BindData {
		f, ferr := memFile(bd.Name, bd.Data)
		if ferr != nil {
			_ = hostFile.Close()
			closeExtras()
			return nil, fmt.Errorf("stage %s: %w", bd.Dest, ferr)
		}
		extraFiles = append(extraFiles, f)
	}

	devnull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		_ = hostFile.Close()
		closeExtras()
		return nil, fmt.Errorf("open /dev/null: %w", err)
	}

	cg, _ := wall.PrepareChildCgroup(sandboxCgroupName(spec.SessionID))
	cmd, cg, startErr := procrun.StartWithCgroup("bwrap", func(useCgroup bool) *exec.Cmd {
		c := exec.CommandContext(context.WithoutCancel(ctx), plan.BwrapPath, plan.Args...)
		c.Stdin = devnull
		c.Stdout = devnull
		c.Stderr = &s.stderr
		c.ExtraFiles = extraFiles
		c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if useCgroup && cg != nil && cg.FD() >= 0 {
			c.SysProcAttr.UseCgroupFD = true
			c.SysProcAttr.CgroupFD = cg.FD()
		}
		return c
	}, cg)
	_ = devnull.Close()
	closeExtras()
	if startErr != nil {
		_ = cg.Remove()
		_ = hostFile.Close()
		return nil, fmt.Errorf("start bubblewrap: %w. Try: install bubblewrap and run host doctor", startErr)
	}

	conn, err := net.FileConn(hostFile)
	_ = hostFile.Close()
	if err != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
		_ = cg.Remove()
		return nil, fmt.Errorf("wrap link socket: %w", err)
	}

	s.started = true
	s.cmd = cmd
	s.proc.SetPID(cmd.Process.Pid)
	if cg != nil {
		s.cgroup = cg
	}
	go s.reap(cmd)
	return conn, nil
}

func (s *Sandbox) reap(cmd *exec.Cmd) {
	err := s.proc.Reap(cmd)
	ex := procrun.ExitFrom(err)
	s.mu.Lock()
	s.exit = ex
	s.cmd = nil
	s.mu.Unlock()
	close(s.done)
}

// Stderr returns the bounded diagnostic stderr captured from bubblewrap.
func (s *Sandbox) Stderr() string { return strings.TrimSpace(s.stderr.String()) }

// Stop asks bubblewrap to exit gracefully, falling back to SIGKILL after grace.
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

// Kill sends SIGKILL to the bubblewrap process group and waits for exit.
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
	_, _ = s.proc.WithLivePID(s.done, func(pid int) error {
		return syscall.Kill(-pid, syscall.SIGKILL)
	})
	<-s.done
	return nil
}

// Wait blocks until bubblewrap exits and returns its exit status.
func (s *Sandbox) Wait() wall.Exit {
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.exit
}

// Abilities reports optional sandbox abilities for the process wall.
func (s *Sandbox) Abilities() wall.Abilities {
	return wall.Abilities{
		Freeze:  true,
		Reflink: wall.ProbeReflink(s.spec.StateHost),
	}
}

// Freeze pauses every process inside the sandbox regardless of process group,
// using the sandbox's delegated child cgroup (cgroup.freeze) when available or
// recursive SIGSTOP on the sandbox process tree otherwise (isolation spec 6.5).
func (s *Sandbox) Freeze(ctx context.Context) error {
	select {
	case <-s.done:
		return errors.New("sandbox has already exited")
	default:
	}
	s.mu.Lock()
	cg := s.cgroup
	started := s.started
	s.mu.Unlock()
	if !started {
		return errors.New("sandbox has not started")
	}
	if cg != nil {
		return procrun.FreezeCgroup(ctx, cg)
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

// Thaw resumes all sandbox processes previously paused by Freeze.
func (s *Sandbox) Thaw() error {
	s.mu.Lock()
	cg := s.cgroup
	stopped := s.stoppedPIDs
	s.stoppedPIDs = nil
	s.mu.Unlock()
	if cg != nil {
		return cg.Thaw()
	}
	_, err := s.proc.WithLivePID(s.done, func(pid int) error {
		return wall.ThawProcessTree(pid, stopped)
	})
	return err
}

// Destroy releases any temporary sandbox resources after Wait returns.
// Session workspace and kept StateDirs belong to the session folder and stay
// across stops until session deletion.
func (s *Sandbox) Destroy() error {
	s.mu.Lock()
	cg := s.cgroup
	s.cgroup = nil
	s.mu.Unlock()
	if cg == nil {
		return nil
	}
	return cg.Remove()
}

func sandboxCgroupName(id string) string {
	var b strings.Builder
	b.WriteString("sandbox-")
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == len("sandbox-") {
		b.WriteString("session")
	}
	return b.String()
}

// BwrapVersion returns the installed bubblewrap version string (for example
// "0.12.0"), or "" if bwrap is missing or could not be queried.
func BwrapVersion(ctx context.Context, bwrapPath string) string {
	if bwrapPath == "" {
		var err error
		bwrapPath, err = exec.LookPath("bwrap")
		if err != nil {
			return ""
		}
	}
	vctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(vctx, bwrapPath, "--version").CombinedOutput()
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(out))
	if len(fields) >= 2 && strings.EqualFold(fields[0], "bubblewrap") {
		return fields[1]
	}
	return strings.TrimSpace(string(out))
}

// supportsDisableUserNS reports whether bwrap supports --disable-userns (>= 0.8.0).
func supportsDisableUserNS(ctx context.Context, bwrapPath string) bool {
	ver := BwrapVersion(ctx, bwrapPath)
	parts := strings.Split(ver, ".")
	if len(parts) < 2 {
		return false
	}
	maj, err1 := strconv.Atoi(parts[0])
	minVal, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return false
	}
	return maj > 0 || minVal >= 8
}

// memFile creates an anonymous readable file holding data, backed by memfd on
// Linux (falling back to an unlinked temp file if memfd_create is unavailable).
func memFile(name string, data []byte) (*os.File, error) {
	if fd, err := unix.MemfdCreate(name, unix.MFD_CLOEXEC); err == nil {
		f := os.NewFile(uintptr(fd), name)
		if _, werr := f.Write(data); werr != nil {
			_ = f.Close()
			return nil, fmt.Errorf("write memfd %s: %w", name, werr)
		}
		if _, serr := f.Seek(0, 0); serr != nil {
			_ = f.Close()
			return nil, fmt.Errorf("seek memfd %s: %w", name, serr)
		}
		return f, nil
	}
	f, err := os.CreateTemp("", "wall-"+name+"-*")
	if err != nil {
		return nil, fmt.Errorf("create temp file %s: %w", name, err)
	}
	_ = os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("write temp file %s: %w", name, err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("seek temp file %s: %w", name, err)
	}
	return f, nil
}
