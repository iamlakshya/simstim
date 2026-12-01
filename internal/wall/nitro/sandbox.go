package nitro

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/jail"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/firecracker"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
	"github.com/iamlakshya/simstim/internal/wallpins"
)

// Driver implements wall.Driver for AWS Nitro Sandboxes (level microvm).
type Driver struct{}

// Name returns "nitro".
func (Driver) Name() string { return DriverName }

// Level returns wall.MicroVM.
func (Driver) Level() wall.Level { return wall.MicroVM }

// Probe checks whether this host can run AWS Nitro Sandboxes.
func (Driver) Probe(ctx context.Context) wall.Probe {
	return ProbeWith(ctx, defaultProbeDeps())
}

// Prepare builds a Nitro Sandbox handle from spec using Firecracker PCI
// transport, direct enclave mode and /dev/nitro_enclaves.
func (Driver) Prepare(_ context.Context, spec wall.Spec) (wall.Sandbox, error) {
	if spec.ID == "" {
		return nil, errors.New("nitro prepare: missing session ID. Try: pass a valid wall.Spec")
	}
	rp := firecracker.DefaultRuntimePaths()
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
	cfg := firecracker.VMConfig{
		VMMPath:         rp.VMM,
		ConfigPath:      filepath.Join(paths.SessionDir(spec.ID), "nitro-fc.json"),
		APISocket:       paths.VMMSocket(spec.ID),
		VsockSocket:     paths.VsockSocket(spec.ID),
		KernelPath:      DefaultGuestEFIPath(),
		CPUs:            cpus,
		MemoryBytes:     mem,
		SessionDiskPath: paths.SessionDisk(spec.ID),
		Transport:       firecracker.TransportPCI,
	}
	if spec.Image != nil && spec.Image.Path != "" {
		cfg.Image = &microvm.DiskVerity{
			Path:          spec.Image.Path,
			RootHash:      spec.Image.RootHash,
			DataBlocks:    spec.Image.DataBlocks,
			HasSuperblock: true,
		}
	}
	return NewSandbox(SandboxOptions{
		Config:           cfg,
		SessionDiskBytes: diskMax,
	}), nil
}

// Open refuses to reattach to a running Nitro Sandbox until live EC2 execution
// is verified by the owner.
func (Driver) Open(_ context.Context, _ string) (wall.Sandbox, error) {
	return nil, stubUnavailableError()
}

// Runner executes a prepared Nitro Firecracker configuration. Production builds
// leave Runner nil (refusing cleanly with wall_unavailable until owner EC2
// verification completes); unit tests inject a fake Runner.
type Runner interface {
	Start(ctx context.Context, cfg VmmConfig, argv []string, js jail.Spec) (net.Conn, error)
	Stop(ctx context.Context, grace time.Duration) error
	Kill() error
	Wait() wall.Exit
}

// SandboxOptions configures NewSandbox.
type SandboxOptions struct {
	Config           firecracker.VMConfig
	SessionDiskBytes int64
	MkfsExt4Path     string
	Runner           Runner // nil refuses cleanly with wall_unavailable (no AWS calls)
}

// Sandbox implements wall.Sandbox for AWS Nitro Sandboxes.
type Sandbox struct {
	opts SandboxOptions

	mu      sync.Mutex
	started bool
	done    chan struct{}
	exit    wall.Exit
}

// NewSandbox builds a Nitro wall.Sandbox from opts, forcing TransportPCI.
func NewSandbox(opts SandboxOptions) *Sandbox {
	opts.Config.Transport = firecracker.TransportPCI
	return &Sandbox{
		opts: opts,
		done: make(chan struct{}),
	}
}

// Start validates the Nitro Firecracker configuration, PCI argv and VMM jail
// spec. When opts.Runner is nil (the default until owner EC2 acceptance), it
// refuses cleanly with wall_unavailable and an actionable Try hint without
// calling AWS or launching an unverified enclave.
func (s *Sandbox) Start(ctx context.Context) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("nitro start cancelled: %w", err)
	}
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return nil, errors.New("nitro sandbox already started. Try: stop the session first")
	}
	s.started = true
	s.mu.Unlock()

	if s.opts.Runner == nil {
		uerr := stubUnavailableError()
		s.finish(wall.Exit{Code: 1, Err: uerr})
		return nil, uerr
	}

	cfg := s.opts.Config
	cfg.Transport = firecracker.TransportPCI
	vc, err := BuildVmmConfig(cfg)
	if err != nil {
		s.finish(wall.Exit{Code: 1, Err: err})
		return nil, err
	}
	argv, err := BuildArgv(cfg)
	if err != nil {
		s.finish(wall.Exit{Code: 1, Err: err})
		return nil, err
	}
	vmmBin := cfg.VMMPath
	if vmmBin == "" {
		vmmBin = firecracker.DefaultRuntimePaths().VMM
	}
	js := VMMJailSpec(cfg, vmmBin, argv)

	conn, err := s.opts.Runner.Start(ctx, vc, argv, js)
	if err != nil {
		cerr := ClassifyStartError("", err)
		s.finish(wall.Exit{Code: 1, Err: cerr})
		return nil, cerr
	}
	go func() {
		s.finish(s.opts.Runner.Wait())
	}()
	return conn, nil
}

// Stop requests a graceful stop from the Runner when running.
func (s *Sandbox) Stop(ctx context.Context, grace time.Duration) error {
	if s.opts.Runner == nil {
		return nil
	}
	return s.opts.Runner.Stop(ctx, grace)
}

// Kill terminates the Runner immediately when running.
func (s *Sandbox) Kill() error {
	if s.opts.Runner == nil {
		return nil
	}
	return s.opts.Runner.Kill()
}

// Wait blocks until the sandbox exits.
func (s *Sandbox) Wait() wall.Exit {
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.exit
}

// Destroy removes generated Nitro config and socket files after exit while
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

// Abilities reports optional sandbox capabilities. Nitro Sandboxes do not
// support memory freeze/snapshots (spec 11, 21.5).
func (s *Sandbox) Abilities() wall.Abilities {
	dir := sessionDiskDir(s.opts.Config.SessionDiskPath)
	return wall.Abilities{
		Freeze:  false,
		Reflink: dir != "" && wall.ProbeReflink(dir),
	}
}

func sessionDiskDir(diskPath string) string {
	if diskPath == "" {
		return ""
	}
	return filepath.Dir(diskPath)
}

func (s *Sandbox) finish(ex wall.Exit) {
	s.mu.Lock()
	select {
	case <-s.done:
		s.mu.Unlock()
		return
	default:
		s.exit = ex
		close(s.done)
		s.mu.Unlock()
	}
}

func stubUnavailableDetails() *UnavailableError {
	return &UnavailableError{
		Code:    "wall_unavailable",
		Message: "the Nitro Sandboxes driver is not yet verified on live EC2 hardware (requires an EC2 instance with --enclave-options Enabled=true, Amazon Linux 2023 kernel6.18 >= " + wallpins.NitroMinAL2023KernelRelease + ", Firecracker >= " + MinFirecrackerVersion + " and the " + wallpins.NitroKernelRuntimeName + " kernel)",
		Hint:    "use a KVM host (--wall microvm with chv/firecracker) or pass --wall gvisor or --wall process on this EC2 instance until Nitro EC2 acceptance is complete",
	}
}

func stubUnavailableError() error {
	return stubUnavailableDetails()
}
