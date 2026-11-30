package supervisor

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/firecracker"
	"github.com/iamlakshya/simstim/internal/wall/nitro"
)

// slotMicroVMSandbox runs a microvm VMM through the optional root-owned slot
// launcher (/usr/local/libexec/<brand>/launch) under a dedicated slot account
// (isolation spec 14.4.6, 21.9, ADR 0043).
type slotMicroVMSandbox struct {
	id         string
	driver     string
	hostName   string
	vmmPath    string
	kernelPath string
	tools      chv.DiskVerity
	rootfs     *chv.DiskVerity
	agentsPath string
	cpus       int
	memBytes   int64
	diskBytes  int64
	manifest   *host.Manifest

	mu      sync.Mutex
	started bool
	pid     int
	slot    string
	vmsDir  string
	done    chan struct{}
	exit    Exit
}

func newSlotMicroVMSandbox(
	id, driver string,
	m *host.Manifest,
	vmmPath, kernelPath string,
	tools chv.DiskVerity,
	rootfs *chv.DiskVerity,
	agentsPath string,
	cpus int,
	memBytes, diskBytes int64,
) *slotMicroVMSandbox {
	return &slotMicroVMSandbox{
		id:         id,
		driver:     driver,
		hostName:   m.HostName,
		vmmPath:    vmmPath,
		kernelPath: kernelPath,
		tools:      tools,
		rootfs:     rootfs,
		agentsPath: agentsPath,
		cpus:       cpus,
		memBytes:   memBytes,
		diskBytes:  diskBytes,
		manifest:   m,
		done:       make(chan struct{}),
	}
}

func (s *slotMicroVMSandbox) Start(ctx context.Context) (net.Conn, error) {
	if s.rootfs == nil {
		return nil, fmt.Errorf("slot microvm %s has no root image. Try: pull a sandbox image and retry", s.id)
	}
	if s.agentsPath == "" {
		return nil, fmt.Errorf("slot microvm %s requires a pinned agents disk. Try: prepare the host runtime and retry", s.id)
	}

	storeOne := func(label, p string) (string, error) {
		sha, _, err := host.FileSHA256(p)
		if err != nil {
			return "", fmt.Errorf("hash %s for slot store: %w", label, err)
		}
		if err := host.LauncherStore(ctx, p, sha); err != nil {
			return "", fmt.Errorf("store %s in slot store: %w", label, err)
		}
		return sha, nil
	}

	vmmSHA, err := storeOne("vmm", s.vmmPath)
	if err != nil {
		return nil, err
	}
	kernelSHA, err := storeOne("kernel", s.kernelPath)
	if err != nil {
		return nil, err
	}
	toolsSHA, err := storeOne("tools", s.tools.Path)
	if err != nil {
		return nil, err
	}
	imageSHA, err := storeOne("image", s.rootfs.Path)
	if err != nil {
		return nil, err
	}
	agentsSHA, err := storeOne("agents", s.agentsPath)
	if err != nil {
		return nil, err
	}

	memMiB := s.memBytes >> 20
	if memMiB < 128 {
		memMiB = 128
	}
	diskGiB := (s.diskBytes + (1 << 30) - 1) >> 30
	if diskGiB < 1 {
		diskGiB = 1
	}

	// Import any locally staged seeded workspace disk before booting so seeded
	// git repos, workspace copies and conversations reach /var/lib/<brand>/vms/<id>/session.disk.
	if err := host.ImportSeededSlotDisk(ctx, s.id); err != nil {
		return nil, fmt.Errorf("import seeded slot disk for %s: %w", s.id, err)
	}

	resp, err := host.LauncherStart(ctx, host.LauncherStartReq{
		Session:         s.id,
		Driver:          s.driver,
		VMM:             vmmSHA,
		Kernel:          kernelSHA,
		Tools:           toolsSHA,
		Image:           imageSHA,
		Agents:          agentsSHA,
		ToolsRootHash:   s.tools.RootHash,
		ToolsDataBlocks: s.tools.DataBlocks,
		ImageRootHash:   s.rootfs.RootHash,
		ImageDataBlocks: s.rootfs.DataBlocks,
		CPUs:            s.cpus,
		MemoryMiB:       memMiB,
		DiskMaxGiB:      diskGiB,
	}, s.hostName)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	s.started = true
	s.pid = resp.PID
	s.slot = resp.Slot
	s.vmsDir = resp.VMsDir
	if s.manifest != nil && s.manifest.Wall != nil {
		s.manifest.Wall.OwnAccount = true
		s.manifest.Wall.Slot = resp.Slot
	}
	s.mu.Unlock()

	if s.manifest != nil {
		_ = s.manifest.Save()
	}

	go s.watchExit(resp.PID)

	vsockPath := filepath.Join(resp.VMsDir, "vsock.sock")
	conn, _, derr := chv.DialVsockRetry(ctx, vsockPath, chv.DefaultVsockPort, chv.DefaultVsockRetryInterval, s.done)
	if derr != nil {
		kctx, kcancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		_ = s.stopViaLauncher(kctx)
		kcancel()
		return nil, fmt.Errorf("connect guest vsock for slot microvm %s (%s): %w", s.id, resp.Slot, derr)
	}
	return conn, nil
}

func (s *slotMicroVMSandbox) watchExit(pid int) {
	if pid <= 0 {
		s.finishExit(Exit{})
		return
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-ticker.C:
			if !slotPIDAlive(pid) {
				s.finishExit(Exit{})
				return
			}
		}
	}
}

func (s *slotMicroVMSandbox) finishExit(ex Exit) {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.done:
		return
	default:
		s.exit = ex
		close(s.done)
	}
}

func (s *slotMicroVMSandbox) Stop(ctx context.Context, _ time.Duration) error {
	return s.stopViaLauncher(ctx)
}

func (s *slotMicroVMSandbox) Kill() error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return s.stopViaLauncher(ctx)
}

func (s *slotMicroVMSandbox) Destroy() error {
	// Destroy on supervisor teardown stops the VMM and frees the slot without
	// removing vms/<id>/ (stopped sessions keep their disks for resume/fork;
	// host.Delete calls host.LauncherDestroy).
	return s.Kill()
}

func (s *slotMicroVMSandbox) Wait() Exit {
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.exit
}

func (s *slotMicroVMSandbox) stopViaLauncher(ctx context.Context) error {
	s.mu.Lock()
	started := s.started
	s.mu.Unlock()
	if !started {
		s.finishExit(Exit{})
		return nil
	}
	err := host.LauncherKill(ctx, s.id)
	s.finishExit(Exit{Err: err})
	return err
}

func newMicroVMSlotSandboxFromManifest(ctx context.Context, id, exe, driver, label string, m *host.Manifest, rootfs *chv.DiskVerity, agentsPath string, cpus int, mem, diskMax int64) (Sandbox, error) {
	switch driver {
	case nitro.DriverName:
		bundle, err := firecracker.ResolveRuntimeBundleForHelper(ctx, label, exe)
		if err != nil {
			return nil, err
		}
		return newSlotMicroVMSandbox(id, driver, m, bundle.VMM, nitro.DefaultGuestEFIPath(), bundle.Tools, rootfs, agentsPath, cpus, mem, diskMax), nil
	case firecracker.DriverName:
		bundle, err := firecracker.ResolveRuntimeBundleForHelper(ctx, label, exe)
		if err != nil {
			return nil, err
		}
		return newSlotMicroVMSandbox(id, driver, m, bundle.VMM, bundle.Kernel, bundle.Tools, rootfs, agentsPath, cpus, mem, diskMax), nil
	default:
		bundle, err := chv.ResolveRuntimeBundleForHelper(ctx, label, exe)
		if err != nil {
			return nil, err
		}
		return newSlotMicroVMSandbox(id, chv.DriverName, m, bundle.VMM, bundle.Kernel, bundle.Tools, rootfs, agentsPath, cpus, mem, diskMax), nil
	}
}
