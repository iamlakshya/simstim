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
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

// openVerifiedFile verifies a runtime file from the host store via fs-verity or
// a sealed memfd copy. Tests replace it to inject fs-verity/memfd behavior.
var openVerifiedFile = supply.OpenVerified

// openReadOnlyFile opens a read-only disk image via os.Root + O_NOFOLLOW.
var openReadOnlyFile = supply.OpenReadOnlyNoFollow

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
func (Driver) Prepare(ctx context.Context, spec wall.Spec) (wall.Sandbox, error) {
	if spec.ID == "" {
		return nil, errors.New("firecracker prepare: missing session ID. Try: pass a valid wall.Spec")
	}
	b, err := ResolveRuntimeBundle("")
	if err != nil {
		return nil, err
	}
	if b.Tools.Path == "" || b.Tools.RootHash == "" || b.Tools.DataBlocks == 0 {
		helper := spec.Helper
		if helper == "" {
			helper, err = os.Executable()
			if err != nil {
				return nil, fmt.Errorf("firecracker prepare: locate host helper for tools image: %w. Try: pass wall.Spec.Helper", err)
			}
		}
		rec, err := microvm.EnsureToolsImageForHelper(ctx, helper, microvm.ToolsBuildOptions{
			AllowExt4Fallback: true,
		})
		if err != nil {
			return nil, err
		}
		b.Tools = rec.DiskVerity()
	}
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
		VMMPath:         b.VMM,
		ConfigPath:      ConfigPath(spec.ID),
		APISocket:       paths.VMMSocket(spec.ID),
		VsockSocket:     paths.VsockSocket(spec.ID),
		KernelPath:      b.Kernel,
		CPUs:            cpus,
		MemoryBytes:     mem,
		Tools:           b.Tools,
		SessionDiskPath: paths.SessionDisk(spec.ID),
		Transport:       TransportMMIO,
		VMMVerify:       b.VMMVerify,
		KernelVerify:    b.KernelVerify,
		PassDiskFDs:     true,
	}
	if spec.Image != nil && spec.Image.Path != "" {
		cfg.Image = &microvm.DiskVerity{
			Path:          spec.Image.Path,
			RootHash:      spec.Image.RootHash,
			DataBlocks:    spec.Image.DataBlocks,
			HasSuperblock: true,
		}
	}
	if _, err := BuildVmmConfig(cfg); err != nil {
		return nil, err
	}
	if _, err := BuildArgv(cfg); err != nil {
		return nil, err
	}
	return NewSandbox(SandboxOptions{
		Config:           cfg,
		SessionDiskBytes: diskMax,
		ExecHelper:       spec.Helper,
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
	ExecHelper       string // optional host helper path for jail-exec Landlock rules inside bwrap
	DisableJail      bool   // disables internal/jail confinement (unit tests with fake VMM scripts only)
	AllowPCI         bool   // must stay false for the firecracker driver; reserved for P6.4 nitro
	BootTimeout      time.Duration
	VsockInterval    time.Duration
	VsockPort        uint32
	SkipVsock        bool // true for --self-test serial-only boots
}

// jailCommand builds a jailed *exec.Cmd for Firecracker. Tests replace it.
var jailCommand = jail.Command

// landlockABI probes the host kernel's Landlock ABI version. Tests replace it.
var landlockABI = jail.LandlockABI

// Sandbox manages one Firecracker microvm process and its sockets.
type Sandbox struct {
	opts SandboxOptions
	proc *microvm.VMMProcess

	mu         sync.Mutex
	started    bool
	vsockReply string
	vmmMode    supply.VerifyMode
	kernelMode supply.VerifyMode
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
	prep, err := microvm.PrepareVerifiedLaunch(microvm.VerifyLaunchInput{
		VMMPath:        cfg.VMMPath,
		VMMVerify:      cfg.VMMVerify,
		KernelPath:     cfg.KernelPath,
		KernelVerify:   cfg.KernelVerify,
		RestoreDir:     cfg.RestoreDir,
		PassDiskFDs:    cfg.PassDiskFDs,
		Tools:          cfg.Tools,
		Image:          cfg.Image,
		AgentsDiskPath: cfg.AgentsDiskPath,
		OpenVerified:   openVerifiedFile,
		OpenReadOnly:   openReadOnlyFile,
	})
	if err != nil {
		return nil, err
	}
	defer prep.Close()

	launchCfg := cfg
	launchCfg.VMMPath = prep.VMMPath
	launchCfg.KernelPath = prep.KernelPath
	launchCfg.Tools = prep.Tools
	launchCfg.Image = prep.Image
	launchCfg.AgentsDiskPath = prep.AgentsDiskPath

	vmmArgv, err := s.prepareStartFiles(ctx, launchCfg, restoring)
	if err != nil {
		return nil, err
	}

	stderr := microvm.NewTailBuffer(microvm.MaxVMMStderrBytes)
	var cmd *exec.Cmd
	jailed := !s.opts.DisableJail
	if jailed {
		js := buildVerifiedJailSpec(launchCfg, prep, vmmArgv, s.opts)
		cmd, err = jailCommand(context.WithoutCancel(ctx), js)
		if err != nil {
			return nil, fmt.Errorf("sandbox_boot: prepare VMM jail: %w", err)
		}
	} else {
		cmd = exec.CommandContext(context.WithoutCancel(ctx), launchCfg.VMMPath, vmmArgv...)
		cmd.ExtraFiles = prep.Files
	}
	cmd.Stderr = stderr
	if launchCfg.SerialConsole {
		cmd.Stdout = stderr
	}
	microvm.SetProcessGroup(cmd)

	startErr := cmd.Start()
	if jailed {
		jail.CloseInternalFiles(cmd, len(prep.Files))
	}
	prep.Close()
	if startErr != nil {
		return nil, fmt.Errorf("sandbox_boot: start Firecracker: %w. Try: run host doctor to check /dev/kvm and the VMM binary", startErr)
	}

	s.mu.Lock()
	s.vmmMode = prep.VMMMode
	s.kernelMode = prep.KernelMode
	s.mu.Unlock()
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
	return microvm.RemoveSocketPaths(s.opts.Config.APISocket, s.opts.Config.VsockSocket, s.opts.Config.ConfigPath)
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

// VerifyModes reports which P4.2 verification modes backed the VMM and guest
// kernel descriptors on the last Start (fsverity or memfd).
func (s *Sandbox) VerifyModes() (vmmMode, kernelMode supply.VerifyMode) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.vmmMode, s.kernelMode
}

func buildVerifiedJailSpec(cfg VMConfig, prep *microvm.PreparedLaunch, vmmArgv []string, opts SandboxOptions) jail.Spec {
	js := VMMJailSpec(cfg, cfg.VMMPath, vmmArgv)
	js.BwrapPath = opts.BwrapPath
	js.ExecHelper = opts.ExecHelper
	js.Files = prep.Files
	// Layer explicit Landlock rules inside bubblewrap only when the host kernel
	// supports Landlock (Linux >= 5.13). Firecracker also supports Linux 5.10,
	// where Landlock ABI is 0 and bubblewrap still enforces user/mount/PID/IPC/
	// UTS/network namespaces, zero capabilities and seccomp.
	if prep.UseJailRule && landlockABI() > 0 {
		js.Rules = append(js.Rules, jail.PathRule{Path: "/dev/kvm", Write: true, IoctlDev: true})
		if cfg.RestoreDir == "" && cfg.ConfigPath != "" {
			js.Rules = append(js.Rules, jail.PathRule{Path: cfg.ConfigPath})
		}
		for _, rw := range []string{cfg.APISocket, cfg.VsockSocket, cfg.SessionDiskPath} {
			if rw != "" {
				js.Rules = append(js.Rules, jail.PathRule{Path: filepath.Dir(rw), Write: true})
			}
		}
		if cfg.RestoreDir != "" {
			js.Rules = append(js.Rules, jail.PathRule{Path: cfg.RestoreDir, Write: true})
		}
	}
	return js
}
