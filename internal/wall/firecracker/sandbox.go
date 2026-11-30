package firecracker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/jail"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/chv"
)

const (
	maxVMMStderrBytes = 64 << 10
	defaultStopGrace  = 5 * time.Second
)

func init() {
	wall.Register(Driver{})
}

// Driver implements wall.Driver for Firecracker microvms (level microvm).
type Driver struct{}

// Name returns "firecracker".
func (Driver) Name() string { return DriverName }

// Level returns wall.MicroVM.
func (Driver) Level() wall.Level { return wall.MicroVM }

// Probe checks whether this host can boot Firecracker microvms.
func (Driver) Probe(ctx context.Context) wall.Probe {
	return ProbeWith(ctx, defaultProbeDeps())
}

// Prepare creates a Firecracker sandbox handle from spec using the default
// pinned runtime store and MMIO transport (never --enable-pci).
func (Driver) Prepare(_ context.Context, spec wall.Spec) (wall.Sandbox, error) {
	if spec.ID == "" {
		return nil, errors.New("firecracker prepare: missing session ID. Try: pass a valid wall.Spec")
	}
	rp := DefaultRuntimePaths()
	cpus := spec.CPUs
	if cpus <= 0 {
		cpus = 2
	}
	mem := spec.MemoryMax
	if mem <= 0 {
		mem = 1 << 30
	}
	diskMax := spec.DiskMax
	if diskMax <= 0 {
		diskMax = chv.DefaultSessionDiskBytes
	}
	cfg := VMConfig{
		VMMPath:         rp.VMM,
		ConfigPath:      ConfigPath(spec.ID),
		APISocket:       paths.VMMSocket(spec.ID),
		VsockSocket:     paths.VsockSocket(spec.ID),
		KernelPath:      rp.Kernel,
		CPUs:            cpus,
		MemoryBytes:     mem,
		SessionDiskPath: paths.SessionDisk(spec.ID),
		Transport:       TransportMMIO,
	}
	if spec.Image != nil && spec.Image.Path != "" {
		cfg.Image = &chv.DiskVerity{
			Path:          spec.Image.Path,
			RootHash:      spec.Image.RootHash,
			HasSuperblock: true,
		}
	}
	return NewSandbox(SandboxOptions{
		Config:           cfg,
		SessionDiskBytes: diskMax,
	}), nil
}

// Open attaches to a running Firecracker microvm by session ID via its API socket.
func (Driver) Open(ctx context.Context, id string) (wall.Sandbox, error) {
	return openSandbox(ctx, id)
}

// SandboxOptions configures NewSandbox.
type SandboxOptions struct {
	Config           VMConfig
	SessionDiskBytes int64
	MkfsExt4Path     string
	BwrapPath        string // optional bubblewrap path override
	DisableJail      bool   // disables internal/jail confinement (unit tests with fake VMM scripts only)
	AllowPCI         bool   // must stay false for the firecracker driver; reserved for P6.4 nitro
	BootTimeout      time.Duration
	VsockInterval    time.Duration
	VsockPort        uint32
	SkipVsock        bool // true for --self-test serial-only boots
}

// jailCommand builds a jailed *exec.Cmd for Firecracker. Tests replace it.
var jailCommand = jail.Command

// Sandbox manages one Firecracker microvm process and its sockets.
type Sandbox struct {
	opts SandboxOptions

	mu         sync.Mutex
	started    bool
	cmd        *exec.Cmd
	stderr     *tailBuffer
	vsockReply string
	exited     chan struct{}
	done       chan struct{}
	exit       wall.Exit
}

// NewSandbox builds a Firecracker wall.Sandbox from opts.
func NewSandbox(opts SandboxOptions) *Sandbox {
	if opts.BootTimeout <= 0 {
		opts.BootTimeout = chv.DefaultBootTimeout
	}
	if opts.VsockInterval <= 0 {
		opts.VsockInterval = chv.DefaultVsockRetryInterval
	}
	if opts.VsockPort == 0 {
		opts.VsockPort = chv.DefaultVsockPort
	}
	if !opts.AllowPCI {
		opts.Config.Transport = TransportMMIO
	}
	return &Sandbox{
		opts:   opts,
		exited: make(chan struct{}),
		done:   make(chan struct{}),
	}
}

// Start writes fc.json, creates the session disk if absent, launches
// Firecracker inside internal/jail (no Firecracker jailer), and dials guest
// init over hybrid virtio-vsock.
func (s *Sandbox) Start(ctx context.Context) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("firecracker start cancelled: %w", err)
	}
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return nil, errors.New("microvm sandbox already started. Try: stop the session first")
	}
	s.started = true
	s.mu.Unlock()

	cfg := s.opts.Config
	if !s.opts.AllowPCI {
		cfg.Transport = TransportMMIO
	}
	if cfg.VMMPath == "" {
		return nil, errors.New("firecracker start: VMMPath is empty. Try: install Firecracker v" + PinnedVMMVersion)
	}
	restoring := cfg.RestoreDir != ""
	vmmArgv, err := s.prepareStartFiles(ctx, cfg, restoring)
	if err != nil {
		return nil, err
	}

	stderr := newTailBuffer(maxVMMStderrBytes)
	var cmd *exec.Cmd
	jailed := !s.opts.DisableJail
	if jailed {
		js := VMMJailSpec(cfg, cfg.VMMPath, vmmArgv)
		js.BwrapPath = s.opts.BwrapPath
		cmd, err = jailCommand(context.WithoutCancel(ctx), js)
		if err != nil {
			return nil, fmt.Errorf("sandbox_boot: prepare VMM jail: %w", err)
		}
	} else {
		cmd = exec.CommandContext(context.WithoutCancel(ctx), cfg.VMMPath, vmmArgv...)
	}
	cmd.Stderr = stderr
	if cfg.SerialConsole {
		cmd.Stdout = stderr
	}
	setProcessGroup(cmd)

	startErr := cmd.Start()
	if jailed {
		jail.CloseInternalFiles(cmd, 0)
	}
	if startErr != nil {
		return nil, fmt.Errorf("sandbox_boot: start Firecracker: %w. Try: run host doctor to check /dev/kvm and the VMM binary", startErr)
	}

	s.mu.Lock()
	s.cmd = cmd
	s.stderr = stderr
	s.mu.Unlock()
	go s.reap(cmd)

	bootCtx, cancel := context.WithTimeout(ctx, s.opts.BootTimeout)
	defer cancel()

	if restoring {
		if err := s.loadSnapshot(bootCtx, cfg); err != nil {
			exitedEarly := false
			select {
			case <-s.done:
				exitedEarly = true
			default:
				_ = s.Kill()
			}
			if detail := startFailureDetail(stderr.String(), s.exitIf(exitedEarly)); detail != "" {
				return nil, fmt.Errorf("sandbox_boot: restore Firecracker snapshot (%s): %w. Try: discard saved memory with stop and resume cold", detail, err)
			}
			return nil, fmt.Errorf("sandbox_boot: restore Firecracker snapshot: %w. Try: discard saved memory with stop and resume cold", err)
		}
	}

	if s.opts.SkipVsock {
		return nil, nil
	}

	conn, reply, err := chv.DialVsockRetry(bootCtx, cfg.VsockSocket, s.opts.VsockPort, s.opts.VsockInterval, s.done)
	if err != nil {
		exitedEarly := false
		select {
		case <-s.done:
			exitedEarly = true
		default:
			_ = s.Kill()
		}
		if detail := startFailureDetail(stderr.String(), s.exitIf(exitedEarly)); detail != "" {
			return nil, fmt.Errorf("sandbox_boot: Firecracker exited or failed to boot (%s): %w. Try: run host doctor", detail, err)
		}
		return nil, fmt.Errorf("sandbox_boot: %w. Try: run host doctor", err)
	}
	s.mu.Lock()
	s.vsockReply = reply
	s.mu.Unlock()
	return conn, nil
}

func (s *Sandbox) reap(cmd *exec.Cmd) {
	err := cmd.Wait()
	close(s.exited)
	ex := exitFrom(err)
	s.mu.Lock()
	s.exit = ex
	s.mu.Unlock()
	close(s.done)
}

// Stop sends SendCtrlAltDel over Firecracker's API socket (falling back to
// SIGTERM when unsupported), waits up to grace for clean exit, and kills the
// process group on timeout.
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
	select {
	case <-s.exited:
		<-s.done
		return nil
	default:
	}
	if grace <= 0 {
		grace = defaultStopGrace
	}

	sent := false
	if s.opts.Config.APISocket != "" {
		cl := NewClient(s.opts.Config.APISocket, s.opts.Config.Transport)
		if err := cl.SendCtrlAltDel(ctx); err == nil {
			sent = true
		}
	}
	if !sent {
		select {
		case <-s.exited:
		default:
			_ = cmd.Process.Signal(syscall.SIGTERM)
		}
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

// Kill terminates the Firecracker process group immediately and waits for exit.
func (s *Sandbox) Kill() error {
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
	select {
	case <-s.exited:
	default:
		killProcessGroup(cmd.Process)
	}
	<-s.done
	return nil
}

// Wait blocks until Firecracker exits and returns its exit status.
func (s *Sandbox) Wait() wall.Exit {
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.exit
}

// Destroy removes the API socket, vsock socket and fc.json after exit while
// keeping the session disk intact for resume or explicit removal.
func (s *Sandbox) Destroy() error {
	var firstErr error
	for _, p := range []string{s.opts.Config.APISocket, s.opts.Config.VsockSocket, s.opts.Config.ConfigPath} {
		if p == "" {
			continue
		}
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = fmt.Errorf("remove %s: %w", p, err)
		}
	}
	return firstErr
}

// Abilities reports optional capabilities of a Firecracker sandbox.
func (s *Sandbox) Abilities() wall.Abilities {
	return wall.Abilities{
		Freeze:  true,
		Reflink: wall.ProbeReflink(filepath.Dir(s.opts.Config.SessionDiskPath)),
	}
}

// Stderr returns the capped (64 KiB) VMM stderr tail captured during the run.
func (s *Sandbox) Stderr() string {
	s.mu.Lock()
	tb := s.stderr
	s.mu.Unlock()
	if tb == nil {
		return ""
	}
	return tb.String()
}

// VsockReply returns the handshake reply line received on CONNECT.
func (s *Sandbox) VsockReply() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.vsockReply
}

func writePrivateFileAtomic(dst string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".fc-cfg-*")
	if err != nil {
		return fmt.Errorf("create temp config: %w", err)
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp config: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("chmod temp config: %w", err)
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("install config: %w", err)
	}
	return nil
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

func (s *Sandbox) exitIf(exited bool) wall.Exit {
	if !exited {
		return wall.Exit{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.exit
}

func startFailureDetail(stderrText string, ex wall.Exit) string {
	if line := lastNonEmptyLine(stderrText); line != "" {
		return line
	}
	if ex.Signal != "" {
		return "signal " + ex.Signal
	}
	if ex.Code != 0 {
		return fmt.Sprintf("exit code %d", ex.Code)
	}
	return ""
}

func lastNonEmptyLine(s string) string {
	lines := strings.Split(s, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if t := strings.TrimSpace(lines[i]); t != "" {
			return t
		}
	}
	return ""
}

type tailBuffer struct {
	mu  sync.Mutex
	cap int
	buf []byte
}

func newTailBuffer(limit int) *tailBuffer { return &tailBuffer{cap: limit} }

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := len(p)
	if n >= t.cap {
		t.buf = append(t.buf[:0], p[n-t.cap:]...)
		return n, nil
	}
	if len(t.buf)+n > t.cap {
		drop := len(t.buf) + n - t.cap
		copy(t.buf, t.buf[drop:])
		t.buf = t.buf[:len(t.buf)-drop]
	}
	t.buf = append(t.buf, p...)
	return n, nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.buf)
}
