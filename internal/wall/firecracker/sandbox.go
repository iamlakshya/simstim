package firecracker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/jail"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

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
		diskMax = microvm.DefaultSessionDiskBytes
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
		cfg.Image = &microvm.DiskVerity{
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

// Open attaches to a running Firecracker microvm by session directory or ID via
// its API socket.
func (Driver) Open(ctx context.Context, sessionDir string) (wall.Sandbox, error) {
	return openSandbox(ctx, sessionDir)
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
	proc *microvm.VMMProcess

	mu         sync.Mutex
	started    bool
	vsockReply string
}

// NewSandbox builds a Firecracker wall.Sandbox from opts.
func NewSandbox(opts SandboxOptions) *Sandbox {
	if opts.BootTimeout <= 0 {
		opts.BootTimeout = microvm.DefaultBootTimeout
	}
	if opts.VsockInterval <= 0 {
		opts.VsockInterval = microvm.DefaultVsockRetryInterval
	}
	if opts.VsockPort == 0 {
		opts.VsockPort = microvm.DefaultVsockPort
	}
	if !opts.AllowPCI {
		opts.Config.Transport = TransportMMIO
	}
	return &Sandbox{
		opts: opts,
		proc: microvm.NewVMMProcess(),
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

	stderr := microvm.NewTailBuffer(microvm.MaxVMMStderrBytes)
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
	microvm.SetProcessGroup(cmd)

	startErr := cmd.Start()
	if jailed {
		jail.CloseInternalFiles(cmd, 0)
	}
	if startErr != nil {
		return nil, fmt.Errorf("sandbox_boot: start Firecracker: %w. Try: run host doctor to check /dev/kvm and the VMM binary", startErr)
	}

	s.proc.Attach(cmd, stderr)

	bootCtx, cancel := context.WithTimeout(ctx, s.opts.BootTimeout)
	defer cancel()

	if restoring {
		if err := s.loadSnapshot(bootCtx, cfg); err != nil {
			exitedEarly := false
			select {
			case <-s.proc.Done():
				exitedEarly = true
			default:
				_ = s.Kill()
			}
			if detail := microvm.StartFailureDetail(stderr.String(), s.proc.ExitIf(exitedEarly)); detail != "" {
				return nil, fmt.Errorf("sandbox_boot: restore Firecracker snapshot (%s): %w. Try: discard saved memory with stop and resume cold", detail, err)
			}
			return nil, fmt.Errorf("sandbox_boot: restore Firecracker snapshot: %w. Try: discard saved memory with stop and resume cold", err)
		}
	}

	if s.opts.SkipVsock {
		return nil, nil
	}

	conn, reply, err := microvm.DialVsockRetry(bootCtx, cfg.VsockSocket, s.opts.VsockPort, s.opts.VsockInterval, s.proc.Done())
	if err != nil {
		exitedEarly := false
		select {
		case <-s.proc.Done():
			exitedEarly = true
		default:
			_ = s.Kill()
		}
		if detail := microvm.StartFailureDetail(stderr.String(), s.proc.ExitIf(exitedEarly)); detail != "" {
			return nil, fmt.Errorf("sandbox_boot: Firecracker exited or failed to boot (%s): %w. Try: run host doctor", detail, err)
		}
		return nil, fmt.Errorf("sandbox_boot: %w. Try: run host doctor", err)
	}
	s.mu.Lock()
	s.vsockReply = reply
	s.mu.Unlock()
	return conn, nil
}

// Stop sends SendCtrlAltDel over Firecracker's API socket (falling back to
// SIGTERM when unsupported), waits up to grace for clean exit, and kills the
// process group on timeout.
func (s *Sandbox) Stop(ctx context.Context, grace time.Duration) error {
	select {
	case <-s.proc.Done():
		return nil
	default:
	}
	cmd := s.proc.Cmd()
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	select {
	case <-s.proc.Exited():
		<-s.proc.Done()
		return nil
	default:
	}
	if grace <= 0 {
		grace = microvm.DefaultStopGrace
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
		case <-s.proc.Exited():
		default:
			_ = cmd.Process.Signal(syscall.SIGTERM)
		}
	}

	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-s.proc.Done():
		return nil
	case <-timer.C:
		return s.Kill()
	case <-ctx.Done():
		return s.Kill()
	}
}

// Kill terminates the Firecracker process group immediately and waits for exit.
func (s *Sandbox) Kill() error { return s.proc.Kill() }

// Wait blocks until Firecracker exits and returns its exit status.
func (s *Sandbox) Wait() wall.Exit { return s.proc.Wait() }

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
func (s *Sandbox) Stderr() string { return s.proc.Stderr() }

// VsockReply returns the handshake reply line received on CONNECT.
func (s *Sandbox) VsockReply() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.vsockReply
}
