//go:build linux

package gvisor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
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

// Sandbox runs one session's guest init inside upstream runsc (gVisor Sentry)
// with --network=none, --directfs=false, --ignore-cgroups, --host-uds=none and
// the supervisor's socketpair passed as guest fd 3 via --pass-fd.
type Sandbox struct {
	spec Spec

	mu            sync.Mutex
	destroyMu     sync.Mutex
	started       bool
	runscPath     string
	rootDir       string
	bundleDir     string
	containerID   string
	deletePending bool
	cmd           *exec.Cmd
	cgroup        procrun.CgroupController
	stoppedPIDs   []int
	exited        chan struct{}
	done          chan struct{}
	exit          wall.Exit
	proc          procrun.ProcessGuard
	stderr        procrun.BoundedBuffer
}

// NewSandbox creates an unstarted gVisor wall sandbox for spec.
func NewSandbox(spec Spec) *Sandbox {
	return &Sandbox{
		spec:   spec,
		exited: make(chan struct{}),
		done:   make(chan struct{}),
	}
}

// Start writes the OCI bundle under SessionDir/bundle, starts upstream runsc
// passing the guest end of the internal/link socketpair on fd 3, and returns
// the supervisor end of the socketpair.
func (s *Sandbox) Start(ctx context.Context) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return nil, errors.New("sandbox already started. Try: stop the session first")
	}

	runscPath, err := s.resolveRunsc()
	if err != nil {
		return nil, err
	}
	sessDir := s.spec.SessionDir
	if sessDir == "" {
		sessDir = paths.SessionDir(s.spec.SessionID)
	}
	rootDir := filepath.Join(sessDir, "runsc")
	bundleDir := filepath.Join(sessDir, "bundle")
	if err := paths.EnsurePrivateDir(rootDir); err != nil {
		return nil, err
	}
	if _, err := PrepareBundle(bundleDir, s.spec); err != nil {
		return nil, err
	}

	cid := containerIDFor(s.spec.SessionID)
	args := RunArgs(rootDir, bundleDir, cid, 3)
	if err := ValidateRunArgs(args); err != nil {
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

	cg, _ := wall.PrepareChildCgroup("sandbox-" + cid)
	runCtx := context.WithoutCancel(ctx)
	cmd, cg, startErr := procrun.StartWithCgroup("runsc", func(useCgroup bool) *exec.Cmd {
		c := exec.CommandContext(runCtx, runscPath, args...)
		c.Stdin = devnull
		c.Stdout = devnull
		c.Stderr = &s.stderr
		c.WaitDelay = procrun.DefaultReapWaitDelay
		c.ExtraFiles = []*os.File{guestFile}
		c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if useCgroup && cg != nil && cg.FD() >= 0 {
			c.SysProcAttr.UseCgroupFD = true
			c.SysProcAttr.CgroupFD = cg.FD()
		}
		return c
	}, cg)
	_ = devnull.Close()
	_ = guestFile.Close()
	if startErr != nil {
		_ = cg.Remove()
		_ = hostFile.Close()
		return nil, fmt.Errorf("start runsc: %w. Try: verify the pinned gVisor runtime and run %s doctor", startErr, brand.HostBinary)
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
	s.runscPath = runscPath
	s.rootDir = rootDir
	s.bundleDir = bundleDir
	s.containerID = cid
	s.cmd = cmd
	s.proc.SetPID(cmd.Process.Pid)
	if cg != nil {
		s.cgroup = cg
	}
	go s.reap(runCtx, cmd, runscPath, rootDir, cid)
	return conn, nil
}

func (s *Sandbox) resolveRunsc() (string, error) {
	if s.spec.RunscPath != "" {
		return s.spec.RunscPath, nil
	}
	return FindPinnedRunsc(runtime.GOARCH)
}

func (s *Sandbox) reap(ctx context.Context, cmd *exec.Cmd, runscPath, rootDir, cid string) {
	err := s.proc.Reap(cmd)
	close(s.exited)
	ex := procrun.ExitFrom(err)
	// Ensure no stale container directory lingers in rootDir after exit.
	delErr := deleteRunscContainer(ctx, runscPath, rootDir, cid)
	if delErr != nil {
		if ex.Err == nil {
			ex.Err = delErr
			if ex.Code == 0 {
				ex.Code = 1
			}
		} else {
			ex.Err = errors.Join(ex.Err, delErr)
		}
	}
	s.mu.Lock()
	s.exit = ex
	s.cmd = nil
	s.deletePending = delErr != nil
	s.mu.Unlock()
	close(s.done)
}

func deleteRunscContainer(ctx context.Context, runscPath, rootDir, cid string) error {
	if runscPath == "" || rootDir == "" || cid == "" {
		return nil
	}
	dctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(dctx, runscPath, DeleteArgs(rootDir, cid)...).CombinedOutput()
	if err == nil || isContainerNotFound(string(out)) {
		return nil
	}
	msg := procrun.FirstNonEmptyLine(string(out))
	if msg != "" {
		return fmt.Errorf("delete gVisor container %s: %w (%s). Try: run %s delete --force --root %s %s", cid, err, msg, runscPath, rootDir, cid)
	}
	return fmt.Errorf("delete gVisor container %s: %w. Try: run %s delete --force --root %s %s", cid, err, runscPath, rootDir, cid)
}

func isContainerNotFound(output string) bool {
	lower := strings.ToLower(output)
	return strings.Contains(lower, "does not exist") ||
		strings.Contains(lower, "not found") ||
		strings.Contains(lower, "cannot find container") ||
		strings.Contains(lower, "no such file or directory")
}

// Stderr returns bounded diagnostic stderr captured from runsc.
func (s *Sandbox) Stderr() string { return strings.TrimSpace(s.stderr.String()) }

// Stop asks the container inside runsc to exit cleanly via SIGTERM, falling
// back to Kill after grace.
func (s *Sandbox) Stop(ctx context.Context, grace time.Duration) error {
	select {
	case <-s.done:
		return nil
	default:
	}
	s.mu.Lock()
	cmd := s.cmd
	runscPath := s.runscPath
	rootDir := s.rootDir
	cid := s.containerID
	s.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	select {
	case <-s.exited:
		<-s.done
		return nil
	default:
	}
	kctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	err := exec.CommandContext(kctx, runscPath, KillArgs(rootDir, cid, "TERM")...).Run()
	cancel()
	if err != nil {
		select {
		case <-s.exited:
		default:
			_ = cmd.Process.Signal(syscall.SIGTERM)
		}
	}
	if grace <= 0 {
		grace = 5 * time.Second
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-s.done:
		return nil
	case <-timer.C:
		return s.killWithContext(context.WithoutCancel(ctx))
	case <-ctx.Done():
		return s.killWithContext(context.WithoutCancel(ctx))
	}
}

// Kill forcefully stops the gVisor sandbox and waits for runsc to exit.
func (s *Sandbox) Kill() error {
	return s.killWithContext(context.Background())
}

func (s *Sandbox) killWithContext(ctx context.Context) error {
	select {
	case <-s.done:
		return nil
	default:
	}
	s.mu.Lock()
	started := s.started
	runscPath := s.runscPath
	rootDir := s.rootDir
	cid := s.containerID
	s.mu.Unlock()
	if !started {
		return nil
	}
	select {
	case <-s.exited:
		<-s.done
		return nil
	default:
	}
	kctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	_ = exec.CommandContext(kctx, runscPath, KillArgs(rootDir, cid, "KILL")...).Run()
	cancel()
	_, _ = s.proc.WithLivePID(s.exited, func(pid int) error {
		return syscall.Kill(-pid, syscall.SIGKILL)
	})
	<-s.done
	return nil
}

// Wait blocks until runsc exits and returns its exit status.
func (s *Sandbox) Wait() wall.Exit {
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.exit
}

// Abilities reports optional sandbox abilities for the gVisor wall.
func (s *Sandbox) Abilities() wall.Abilities {
	return wall.Abilities{
		Freeze:  true,
		Reflink: wall.ProbeReflink(s.spec.StateHost),
	}
}

// Freeze pauses every process inside the gVisor sandbox via its delegated child
// cgroup (or process-tree SIGSTOP fallback).
func (s *Sandbox) Freeze(ctx context.Context) error {
	select {
	case <-s.exited:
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
		return cg.Freeze(ctx)
	}
	var stopped []int
	ran, err := s.proc.WithLivePID(s.exited, func(pid int) error {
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

// Thaw resumes all gVisor sandbox processes previously paused by Freeze.
func (s *Sandbox) Thaw() error {
	s.mu.Lock()
	cg := s.cgroup
	stopped := slices.Clone(s.stoppedPIDs)
	s.mu.Unlock()
	if cg != nil {
		return cg.Thaw()
	}
	_, err := s.proc.WithLivePID(s.exited, func(pid int) error {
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

// Destroy cleans up the transient runsc root and OCI bundle directories in the
// session folder while keeping /work and kept StateDirs intact across stops.
func (s *Sandbox) Destroy() error {
	s.destroyMu.Lock()
	defer s.destroyMu.Unlock()

	s.mu.Lock()
	runscPath := s.runscPath
	rootDir := s.rootDir
	bundleDir := s.bundleDir
	cid := s.containerID
	deletePending := s.deletePending
	cg := s.cgroup
	s.mu.Unlock()

	var errs []error
	if deletePending {
		if err := deleteRunscContainer(context.Background(), runscPath, rootDir, cid); err != nil {
			errs = append(errs, err)
		} else {
			deletePending = false
			s.mu.Lock()
			s.deletePending = false
			s.mu.Unlock()
		}
	}
	if cg != nil {
		if err := cg.Remove(); err != nil {
			errs = append(errs, err)
		} else {
			s.mu.Lock()
			if s.cgroup == cg {
				s.cgroup = nil
			}
			s.mu.Unlock()
		}
	}
	if rootDir == "" && s.spec.SessionDir != "" {
		rootDir = filepath.Join(s.spec.SessionDir, "runsc")
	}
	if bundleDir == "" && s.spec.SessionDir != "" {
		bundleDir = filepath.Join(s.spec.SessionDir, "bundle")
	}
	// Retain rootDir while container deletion is still pending so a subsequent
	// Destroy retry can still locate the container state under rootDir.
	if !deletePending && rootDir != "" {
		if err := os.RemoveAll(rootDir); err != nil {
			errs = append(errs, err)
		}
	}
	if bundleDir != "" {
		if err := os.RemoveAll(bundleDir); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func containerIDFor(sessionID string) string {
	var sb strings.Builder
	for _, r := range sessionID {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			sb.WriteRune(r)
		default:
			sb.WriteByte('_')
		}
	}
	if sb.Len() == 0 {
		return "session"
	}
	return "s-" + sb.String()
}
