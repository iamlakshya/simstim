package supervisor

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/firecracker"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
	"github.com/iamlakshya/simstim/internal/wall/nitro"
)

// slotMicroVMSandbox runs a microvm VMM through the optional root-owned slot
// launcher (/usr/local/libexec/<brand>/launch) under a dedicated slot account
// (isolation spec 14.4.6, 21.9, ADR 0043).
type slotMicroVMSandbox struct {
	id             string
	driver         string
	hostName       string
	vmmPath        string
	kernelPath     string
	vmmVerify      *supply.VerifiedSpec
	kernelVerify   *supply.VerifiedSpec
	openVerified   func(path string, spec supply.VerifiedSpec) (*supply.VerifiedFile, error)
	tools          microvm.DiskVerity
	rootfs         *microvm.DiskVerity
	agentsPath     string
	cpus           int
	memBytes       int64
	diskBytes      int64
	keepSystem     bool
	sudo           bool
	docker         bool
	guestHome      string
	workspaceGuest string

	mu        sync.Mutex
	started   bool
	pid       int
	slot      string
	vmsDir    string
	done      chan struct{}
	watchDone chan struct{}
	exit      Exit
}

func newSlotMicroVMSandbox(
	id, driver string,
	m *host.Manifest,
	vmmPath, kernelPath string,
	vmmVerify, kernelVerify *supply.VerifiedSpec,
	tools microvm.DiskVerity,
	rootfs *microvm.DiskVerity,
	agentsPath string,
	cpus int,
	memBytes, diskBytes int64,
) *slotMicroVMSandbox {
	sb := &slotMicroVMSandbox{
		id:           id,
		driver:       driver,
		vmmPath:      vmmPath,
		kernelPath:   kernelPath,
		vmmVerify:    vmmVerify,
		kernelVerify: kernelVerify,
		tools:        tools,
		rootfs:       rootfs,
		agentsPath:   agentsPath,
		cpus:         cpus,
		memBytes:     memBytes,
		diskBytes:    diskBytes,
		done:         make(chan struct{}),
	}
	if m != nil {
		sb.hostName = m.HostName
		if m.Wall != nil {
			sb.keepSystem = m.Wall.System == "keep"
			sb.sudo = m.Wall.Sudo
			sb.docker = m.Wall.Docker
			sb.guestHome = m.Wall.GuestHome
			sb.workspaceGuest = m.Wall.WorkspaceGuest
		}
		vmmSpec, kernSpec := buildMicroVMVerifySpecs(driver, vmmVerify, kernelVerify, m)
		sb.vmmVerify = vmmSpec
		if driver != nitro.DriverName {
			sb.kernelVerify = kernSpec
		}
	}
	return sb
}

func (s *slotMicroVMSandbox) Slot() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.slot
}

func (s *Supervisor) recordSandboxSlot() {
	sp, ok := s.sb.(interface{ Slot() string })
	if !ok {
		return
	}
	slot := sp.Slot()
	if slot == "" {
		return
	}
	s.mu.Lock()
	if s.m != nil && s.m.Wall != nil {
		wCopy := *s.m.Wall
		wCopy.OwnAccount = true
		wCopy.Slot = slot
		s.m.Wall = &wCopy
		s.dirty = true
	}
	s.mu.Unlock()
}

func (s *slotMicroVMSandbox) Start(ctx context.Context) (net.Conn, error) {
	if s.rootfs == nil {
		return nil, fmt.Errorf("slot microvm %s has no root image. Try: pull a sandbox image and retry", s.id)
	}
	if s.agentsPath == "" {
		return nil, fmt.Errorf("slot microvm %s requires a pinned agents disk. Try: prepare the host runtime and retry", s.id)
	}

	openVerified := s.openVerified
	if openVerified == nil {
		openVerified = supply.OpenVerified
	}
	hashOne := func(label, p string, verify *supply.VerifiedSpec) (string, error) {
		if verify != nil {
			specCopy := *verify
			specCopy.NoExec = true
			vf, err := openVerified(p, specCopy)
			if err != nil {
				return "", fmt.Errorf("verify %s for slot store: %w", label, err)
			}
			_ = vf.Close()
			return strings.ToLower(strings.TrimPrefix(strings.TrimSpace(verify.SHA256), "sha256:")), nil
		}
		sha, _, err := host.FileSHA256(p)
		if err != nil {
			return "", fmt.Errorf("hash %s for slot store: %w", label, err)
		}
		return sha, nil
	}

	vmmSHA, err := hashOne("vmm", s.vmmPath, s.vmmVerify)
	if err != nil {
		return nil, err
	}
	kernelSHA, err := hashOne("kernel", s.kernelPath, s.kernelVerify)
	if err != nil {
		return nil, err
	}
	toolsSHA, err := hashOne("tools", s.tools.Path, nil)
	if err != nil {
		return nil, err
	}
	imageSHA, err := hashOne("image", s.rootfs.Path, nil)
	if err != nil {
		return nil, err
	}
	agentsSHA, err := hashOne("agents", s.agentsPath, nil)
	if err != nil {
		return nil, err
	}

	for _, item := range []struct {
		label, path, sha string
	}{
		{"vmm", s.vmmPath, vmmSHA},
		{"kernel", s.kernelPath, kernelSHA},
		{"tools", s.tools.Path, toolsSHA},
		{"image", s.rootfs.Path, imageSHA},
		{"agents", s.agentsPath, agentsSHA},
	} {
		if err := host.LauncherStore(ctx, item.path, item.sha); err != nil {
			return nil, fmt.Errorf("store %s in slot store: %w", item.label, err)
		}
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
		KeepSystem:      s.keepSystem,
		Sudo:            s.sudo,
		Docker:          s.docker,
		GuestHome:       s.guestHome,
		WorkspaceGuest:  s.workspaceGuest,
	}, s.hostName)
	if err != nil {
		return nil, err
	}

	watchDone := make(chan struct{})
	s.mu.Lock()
	s.started = true
	s.pid = resp.PID
	s.slot = resp.Slot
	s.vmsDir = resp.VMsDir
	s.watchDone = watchDone
	s.mu.Unlock()

	go s.watchExit(resp.PID, watchDone)

	vsockPath := filepath.Join(resp.VMsDir, "vsock.sock")
	conn, _, derr := microvm.DialVsockRetry(ctx, vsockPath, microvm.DefaultVsockPort, microvm.DefaultVsockRetryInterval, s.done)
	if derr != nil {
		kctx, kcancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		_ = s.stopViaLauncher(kctx)
		kcancel()
		return nil, fmt.Errorf("connect guest vsock for slot microvm %s (%s): %w", s.id, resp.Slot, derr)
	}
	return conn, nil
}

func (s *slotMicroVMSandbox) watchExit(pid int, watchDone chan struct{}) {
	defer close(watchDone)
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
	pid := s.pid
	watchDone := s.watchDone
	s.mu.Unlock()
	if !started {
		s.finishExit(Exit{})
		return nil
	}
	err := host.LauncherKill(ctx, s.id)
	if err != nil {
		// Keep s.done open while the separate-account VMM may still be running;
		// only record exit once the process is confirmed gone.
		if pid > 0 && !slotPIDAlive(pid) {
			s.finishExit(Exit{Err: err})
			if watchDone != nil {
				<-watchDone
			}
		}
		return err
	}
	s.finishExit(Exit{})
	if watchDone != nil {
		<-watchDone
	}
	return nil
}

func newMicroVMSlotSandboxFromManifest(ctx context.Context, id, exe, driver, label string, m *host.Manifest, rootfs *microvm.DiskVerity, agentsPath string, cpus int, mem, diskMax int64) (Sandbox, error) {
	switch driver {
	case nitro.DriverName:
		bundle, err := firecracker.ResolveRuntimeBundleForHelper(ctx, label, exe)
		if err != nil {
			return nil, err
		}
		return newSlotMicroVMSandbox(id, driver, m, bundle.VMM, nitro.DefaultGuestEFIPath(), bundle.VMMVerify, nil, bundle.Tools, rootfs, agentsPath, cpus, mem, diskMax), nil
	case firecracker.DriverName:
		bundle, err := firecracker.ResolveRuntimeBundleForHelper(ctx, label, exe)
		if err != nil {
			return nil, err
		}
		return newSlotMicroVMSandbox(id, driver, m, bundle.VMM, bundle.Kernel, bundle.VMMVerify, bundle.KernelVerify, bundle.Tools, rootfs, agentsPath, cpus, mem, diskMax), nil
	default:
		bundle, err := chv.ResolveRuntimeBundleForHelper(ctx, label, exe)
		if err != nil {
			return nil, err
		}
		return newSlotMicroVMSandbox(id, chv.DriverName, m, bundle.VMM, bundle.Kernel, bundle.VMMVerify, bundle.KernelVerify, bundle.Tools, rootfs, agentsPath, cpus, mem, diskMax), nil
	}
}
