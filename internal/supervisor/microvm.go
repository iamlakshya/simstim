package supervisor

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/firecracker"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
	"github.com/iamlakshya/simstim/internal/wall/nitro"
)

func isMicroVMDriver(driver string) bool {
	return driver == chv.DriverName || driver == firecracker.DriverName || driver == nitro.DriverName
}

func microVMInitArgs(w *host.WallRecord) []string {
	args := []string{"wall-init"}
	if w == nil {
		return args
	}
	if w.System == "keep" {
		args = append(args, "--keep-system")
	}
	if w.Sudo {
		args = append(args, "--sudo")
	}
	if w.Docker {
		args = append(args, "--docker")
	}
	// Pass flag values as separate tokens without '=' because the Linux kernel
	// routes any cmdline token containing '=' into init's envp instead of argv.
	if w.GuestHome != "" && w.GuestHome != api.DefaultGuestHome {
		args = append(args, "--guest-home-b64", base64.RawURLEncoding.EncodeToString([]byte(w.GuestHome)))
	}
	if w.WorkspaceGuest != "" && w.WorkspaceGuest != "/work" {
		args = append(args, "--workspace-b64", base64.RawURLEncoding.EncodeToString([]byte(w.WorkspaceGuest)))
	}
	return args
}

// logBootTimings records per-phase start timings to the supervisor log
// (isolation spec 12: VMM up, kernel/guest init, link ctl, holder).
func (s *Supervisor) logBootTimings(t0, tSB, tCtl time.Time) {
	tDone := time.Now()
	attrs := []any{
		"sandbox_start_ms", tSB.Sub(t0).Milliseconds(),
		"link_ctl_ms", tCtl.Sub(tSB).Milliseconds(),
		"holder_ms", tDone.Sub(tCtl).Milliseconds(),
		"total_ms", tDone.Sub(t0).Milliseconds(),
	}
	if bt, ok := s.sb.(interface{ BootTimings() microvm.BootTimings }); ok {
		t := bt.BootTimings()
		attrs = append(attrs,
			"vmm_up_ms", t.VMMUp.Milliseconds(),
			"guest_init_ms", t.GuestInit.Milliseconds(),
		)
	}
	s.log.Info("sandbox boot timings", attrs...)
}

// runMicroVM resolves the microvm runtime, matching helper tools image, rootfs
// image and optional agents disk recorded on m and starts the supervisor over
// Cloud Hypervisor or Firecracker. When m has a valid saved memory snapshot,
// it restores from paths.MemorySnapshotDir with automatic fallback to cold boot.
func runMicroVM(id, exe string, m *host.Manifest) error {
	if m.Wall != nil && m.Wall.MemoryKept && host.HasMemorySnapshot(id) {
		sb, expect, err := newMicroVMSandboxFor(id, exe, m, paths.MemorySnapshotDir(id))
		if err != nil {
			recordMicroVMStartError(id, m, err)
			return err
		}
		if _, reason, ok := host.ValidateMemorySnapshot(id, expect); ok {
			return RunWith(id, sb, Options{
				EgressExe:     exe,
				RestoreMemory: true,
				ColdSandbox: func() (Sandbox, error) {
					return NewMicroVMSandbox(id, exe, m)
				},
			})
		} else {
			_ = host.RemoveMemorySnapshot(id)
			m.Wall.MemoryKept = false
			_ = m.Save()
			coldSB, cerr := NewMicroVMSandbox(id, exe, m)
			if cerr != nil {
				recordMicroVMStartError(id, m, cerr)
				return cerr
			}
			return RunWith(id, coldSB, Options{
				EgressExe:            exe,
				MemoryFallbackReason: reason,
			})
		}
	}
	sb, err := NewMicroVMSandbox(id, exe, m)
	if err != nil {
		recordMicroVMStartError(id, m, err)
		return err
	}
	return RunWith(id, sb, Options{EgressExe: exe, ConverterExe: exe})
}

func recordMicroVMStartError(id string, m *host.Manifest, err error) {
	if lf, lerr := host.OpenRotatingLog(paths.SupervisorLog(id)); lerr == nil {
		host.NewSessionLogger(lf).Error("microvm sandbox setup failed", "err", err)
		_ = lf.Close()
	}
	if m == nil {
		return
	}
	code := 127
	reason := startErrorReason(err.Error())
	if reason == "" {
		reason = "microvm sandbox failed to start"
	}
	m.Status = host.Status{State: host.StateErrored, Since: time.Now().UTC(), ExitCode: &code, Reason: reason}
	_ = m.Save()
}

// startErrorReason cleans a start error for the manifest's reason. A message
// too long to keep whole is shortened before its last "Try:" hint, so the
// hint survives a long path.
func startErrorReason(s string) string {
	i := strings.LastIndex(s, "Try:")
	if i <= 0 || utf8.RuneCountInString(s) <= maxDetailRunes {
		return api.CleanText(s, maxDetailRunes)
	}
	hint := api.CleanText(s[i:], maxReasonRunes)
	msg := api.CleanText(strings.TrimSpace(s[:i]), maxDetailRunes-utf8.RuneCountInString(hint)-1)
	if msg == "" {
		return hint
	}
	return msg + " " + hint
}

// NewMicroVMSandbox builds a Cloud Hypervisor or Firecracker microvm Sandbox
// from m, ensuring the dm-verity tools image matches exe (defaulting to the
// running helper binary when exe is empty).
func NewMicroVMSandbox(id, exe string, m *host.Manifest) (Sandbox, error) {
	sb, _, err := newMicroVMSandboxFor(id, exe, m, "")
	return sb, err
}

func newMicroVMSandboxFor(id, exe string, m *host.Manifest, restoreDir string) (Sandbox, host.MemorySnapshotExpect, error) {
	if exe == "" {
		var err error
		exe, err = os.Executable()
		if err != nil {
			return nil, host.MemorySnapshotExpect{}, fmt.Errorf("locate host helper binary for microvm tools image: %w. Try: reinstall the host helper with host upgrade", err)
		}
	}
	label := ""
	driver := chv.DriverName
	if m.Wall != nil {
		label = m.Wall.Runtime
		if m.Wall.Driver != "" {
			driver = m.Wall.Driver
		}
	}
	rootfs, err := resolveMicroVMRootfs(m)
	if err != nil {
		return nil, host.MemorySnapshotExpect{}, err
	}
	agentsPath := resolveMicroVMAgentsDisk(m)

	cpus := m.Limits.CPUs
	if cpus <= 0 {
		cpus = 2
	}
	mem := m.Limits.MemoryMax
	if mem <= 0 {
		mem = 1 << 30
	}
	diskMax := m.Limits.DiskMax
	if diskMax <= 0 {
		diskMax = microvm.DefaultSessionDiskBytes
	}

	bwrapPath, _ := exec.LookPath("bwrap")

	initArgs := microVMInitArgs(m.Wall)

	ctx, cancel := context.WithTimeout(context.Background(), microvm.DefaultBootTimeout)
	defer cancel()

	if m.Wall != nil && m.Wall.OwnAccount {
		sb, err := newMicroVMSlotSandboxFromManifest(ctx, id, exe, driver, label, m, rootfs, agentsPath, cpus, mem, diskMax)
		return sb, host.MemorySnapshotExpect{}, err
	}

	imgHash := ""
	if rootfs != nil {
		imgHash = rootfs.RootHash
	}

	if driver == nitro.DriverName {
		bundle, err := firecracker.ResolveRuntimeBundleForHelper(ctx, label, exe)
		if err != nil {
			return nil, host.MemorySnapshotExpect{}, err
		}
		return nitro.NewSandbox(nitro.SandboxOptions{
			Config: firecracker.VMConfig{
				VMMPath:         bundle.VMM,
				ConfigPath:      filepath.Join(paths.SessionDir(id), "nitro-fc.json"),
				APISocket:       paths.VMMSocket(id),
				VsockSocket:     paths.VsockSocket(id),
				KernelPath:      nitro.DefaultGuestEFIPath(),
				CPUs:            cpus,
				MemoryBytes:     mem,
				Tools:           bundle.Tools,
				Image:           rootfs,
				AgentsDiskPath:  agentsPath,
				SessionDiskPath: paths.SessionDisk(id),
				InitArgs:        initArgs,
				Transport:       firecracker.TransportPCI,
			},
			SessionDiskBytes: diskMax,
		}), host.MemorySnapshotExpect{}, nil
	}

	if driver == firecracker.DriverName {
		bundle, err := firecracker.ResolveRuntimeBundleForHelper(ctx, label, exe)
		if err != nil {
			return nil, host.MemorySnapshotExpect{}, err
		}
		vmmVerify, kernelVerify := buildMicroVMVerifySpecs(firecracker.DriverName, bundle.VMMVerify, bundle.KernelVerify, m)
		expect := host.MemorySnapshotExpect{
			Driver:        firecracker.DriverName,
			Runtime:       bundle.Label,
			ToolsRootHash: bundle.Tools.RootHash,
			ImageRootHash: imgHash,
			AgentsDigest:  m.Agents,
			CPUs:          cpus,
			MemoryBytes:   mem,
			VsockSocket:   paths.VsockSocket(id),
		}
		return &firecrackerSandbox{
			Sandbox: firecracker.NewSandbox(firecracker.SandboxOptions{
				Config: firecracker.VMConfig{
					VMMPath:         bundle.VMM,
					ConfigPath:      firecracker.ConfigPath(id),
					APISocket:       paths.VMMSocket(id),
					VsockSocket:     paths.VsockSocket(id),
					KernelPath:      bundle.Kernel,
					CPUs:            cpus,
					MemoryBytes:     mem,
					Tools:           bundle.Tools,
					Image:           rootfs,
					AgentsDiskPath:  agentsPath,
					SessionDiskPath: paths.SessionDisk(id),
					InitArgs:        initArgs,
					Transport:       firecracker.TransportMMIO,
					VMMVerify:       vmmVerify,
					KernelVerify:    kernelVerify,
					PassDiskFDs:     true,
					RestoreDir:      restoreDir,
				},
				SessionDiskBytes: diskMax,
				BwrapPath:        bwrapPath,
				ExecHelper:       exe,
				BootTimeout:      microvm.DefaultBootTimeout,
			}),
			vmmVersion:    firecracker.PinnedVMMVersion,
			toolsRootHash: bundle.Tools.RootHash,
			imageRootHash: imgHash,
		}, expect, nil
	}

	bundle, err := chv.ResolveRuntimeBundleForHelper(ctx, label, exe)
	if err != nil {
		return nil, host.MemorySnapshotExpect{}, err
	}
	vmmVerify, kernelVerify := buildMicroVMVerifySpecs(chv.DriverName, bundle.VMMVerify, bundle.KernelVerify, m)
	expect := host.MemorySnapshotExpect{
		Driver:        chv.DriverName,
		Runtime:       bundle.Label,
		ToolsRootHash: bundle.Tools.RootHash,
		ImageRootHash: imgHash,
		AgentsDigest:  m.Agents,
		CPUs:          cpus,
		MemoryBytes:   mem,
		VsockSocket:   paths.VsockSocket(id),
	}
	return &chvSandbox{
		Sandbox: chv.NewSandbox(chv.SandboxOptions{
			Config: chv.VMConfig{
				VMMPath:         bundle.VMM,
				CHRemotePath:    bundle.CHRemote,
				APISocket:       paths.VMMSocket(id),
				VsockSocket:     paths.VsockSocket(id),
				KernelPath:      bundle.Kernel,
				CPUs:            cpus,
				MemoryBytes:     mem,
				Tools:           bundle.Tools,
				Image:           rootfs,
				AgentsDiskPath:  agentsPath,
				SessionDiskPath: paths.SessionDisk(id),
				SessionDirect:   true,
				InitArgs:        initArgs,
				VMMVerify:       vmmVerify,
				KernelVerify:    kernelVerify,
				PassDiskFDs:     true,
				RestoreDir:      restoreDir,
			},
			SessionDiskBytes: diskMax,
			BwrapPath:        bwrapPath,
			ExecHelper:       exe,
			BootTimeout:      microvm.DefaultBootTimeout,
		}),
		vmmVersion:    chv.PinnedVMMVersion,
		toolsRootHash: bundle.Tools.RootHash,
		imageRootHash: imgHash,
	}, expect, nil
}

func resolveMicroVMRootfs(m *host.Manifest) (*microvm.DiskVerity, error) {
	if m.Image == nil {
		return nil, fmt.Errorf("microvm session %s has no root image recorded in its manifest. Try: recreate the session after pulling an image", m.ID)
	}
	query := m.Image.PlatformDigest
	if query == "" {
		query = m.Image.Digest
	}
	rec, imgPath, err := host.ImageStore().Get(query)
	if err != nil {
		return nil, fmt.Errorf("locate microvm root image %s: %w", query, err)
	}
	f, err := os.Open(filepath.Clean(imgPath))
	if err != nil {
		return nil, fmt.Errorf("open microvm root image %s: %w", imgPath, err)
	}
	rootHash, dataBlocks, _, inspectErr := image.InspectExt4Verity(f)
	_ = f.Close()
	if inspectErr != nil {
		return nil, fmt.Errorf("inspect microvm root image %s: %w", imgPath, inspectErr)
	}
	wantHash := m.Image.RootHash
	if wantHash == "" {
		wantHash = rec.RootHash
	}
	if wantHash != "" && !strings.EqualFold(rootHash, wantHash) {
		return nil, fmt.Errorf("microvm root image %s root hash %s does not match recorded %s. Try: remove and re-pull the image", imgPath, rootHash, wantHash)
	}
	return &microvm.DiskVerity{
		Path:          imgPath,
		RootHash:      rootHash,
		DataBlocks:    dataBlocks,
		HasSuperblock: true,
	}, nil
}

func resolveMicroVMAgentsDisk(m *host.Manifest) string {
	// Only attach the verified pinned agents disk recorded on the session
	// manifest; never fall back to LatestAgentsDisk(), which on an upgraded
	// host could point at a legacy host-installed disk (decision 0061).
	if m.Agents != "" {
		if p, err := host.AgentsDiskPath(m.Agents); err == nil {
			return p
		}
	}
	return ""
}

func buildMicroVMVerifySpecs(driver string, vmmBase, kernBase *supply.VerifiedSpec, m *host.Manifest) (vmmVerify, kernelVerify *supply.VerifiedSpec) {
	if vmmBase != nil {
		v := *vmmBase
		v.HostName = m.HostName
		vmmVerify = &v
	}
	if kernBase != nil {
		k := *kernBase
		k.HostName = m.HostName
		kernelVerify = &k
	}
	if m.Wall != nil && len(m.Wall.RuntimeAssets) > 0 {
		vmmVerify, kernelVerify = applyStartRequestRuntimePins(driver, m.Wall.RuntimeAssets, runtime.GOARCH, m.HostName, vmmVerify, kernelVerify)
	}
	return vmmVerify, kernelVerify
}

// applyStartRequestRuntimePins overrides the bundle's VMM and guest kernel
// verification specs with any matching client-supplied runtime entries from
// the start request (isolation spec 20.5).
func applyStartRequestRuntimePins(
	driver string,
	assets []api.RuntimeAsset,
	arch, hostName string,
	vmmVerify, kernelVerify *supply.VerifiedSpec,
) (vmm, kernel *supply.VerifiedSpec) {
	vmm, kernel = vmmVerify, kernelVerify
	vmmPrefix := "cloud-hypervisor"
	if driver == firecracker.DriverName {
		vmmPrefix = firecracker.DriverName
	}
	for _, it := range assets {
		if it.Arch != "" && it.Arch != arch {
			continue
		}
		hexDigest, ok := api.NormalizeSHA256Hex(it.SHA256)
		if !ok || it.Size <= 0 {
			continue
		}
		fsvHex := ""
		if strings.TrimSpace(it.FSVerity) != "" {
			if norm, ok := api.NormalizeSHA256Hex(it.FSVerity); ok {
				fsvHex = norm
			}
		}
		switch {
		case it.Kind == "ch-remote" || strings.HasPrefix(it.Name, "ch-remote"):
			continue
		case (it.Kind == "vmm" && (it.Name == "" || strings.HasPrefix(it.Name, vmmPrefix))) || strings.HasPrefix(it.Name, vmmPrefix):
			vmm = &supply.VerifiedSpec{
				Name:     "VMM",
				HostName: hostName,
				SHA256:   hexDigest,
				FSVerity: fsvHex,
				Size:     it.Size,
			}
		case it.Kind == "kernel" || strings.HasPrefix(it.Name, "vmlinux") || strings.HasPrefix(it.Name, "Image"):
			kernel = &supply.VerifiedSpec{
				Name:     "guest kernel",
				HostName: hostName,
				SHA256:   hexDigest,
				FSVerity: fsvHex,
				Size:     it.Size,
			}
		}
	}
	return vmm, kernel
}
