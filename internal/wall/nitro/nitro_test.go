package nitro

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/jail"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/firecracker"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
	"github.com/iamlakshya/simstim/internal/wallpins"
)

type fakeFileInfo struct {
	name string
	dir  bool
}

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return 1024 }
func (f fakeFileInfo) Mode() fs.FileMode  { return 0o644 }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return f.dir }
func (f fakeFileInfo) Sys() any           { return nil }

func validTestConfig(t *testing.T) firecracker.VMConfig {
	t.Helper()
	dir := t.TempDir()
	return firecracker.VMConfig{
		VMMPath:         filepath.Join(dir, "firecracker"),
		ConfigPath:      filepath.Join(dir, "nitro-fc.json"),
		APISocket:       filepath.Join(dir, "vm.vmm"),
		VsockSocket:     filepath.Join(dir, "vm.vsock"),
		KernelPath:      filepath.Join(dir, "guest-efi"),
		CPUs:            2,
		MemoryBytes:     513 << 20, // odd MiB should round up to 514 MiB (2 MiB step)
		Tools:           microvm.DiskVerity{Path: filepath.Join(dir, "tools.erofs"), RootHash: strings.Repeat("a", 64), DataBlocks: 16},
		Image:           &microvm.DiskVerity{Path: filepath.Join(dir, "image.img"), RootHash: strings.Repeat("b", 64), DataBlocks: 32},
		AgentsDiskPath:  filepath.Join(dir, "agents.erofs"),
		SessionDiskPath: filepath.Join(dir, "disk.img"),
	}
}

func TestBuildVmmConfigArgvAndJailSpec(t *testing.T) {
	cfg := validTestConfig(t)

	vc, err := BuildVmmConfig(cfg)
	if err != nil {
		t.Fatalf("BuildVmmConfig: %v", err)
	}
	if vc.MachineConfig.MemSizeMiB != 514 {
		t.Fatalf("MemSizeMiB = %d, want 514 (rounded up to 2 MiB step)", vc.MachineConfig.MemSizeMiB)
	}
	if vc.Enclave == nil || vc.Enclave.EnclaveType != "Nitro" {
		t.Fatalf("Enclave = %+v, want Nitro", vc.Enclave)
	}
	if strings.Contains(vc.BootSource.BootArgs, "pci=off") {
		t.Fatalf("Nitro boot args must not disable PCI: %q", vc.BootSource.BootArgs)
	}
	if len(vc.Drives) != 4 {
		t.Fatalf("drives = %d, want 4", len(vc.Drives))
	}

	raw, err := MarshalVmmConfig(cfg)
	if err != nil {
		t.Fatalf("MarshalVmmConfig: %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("unmarshal config json: %v", err)
	}
	if _, hasBalloon := obj["balloon"]; hasBalloon {
		t.Fatalf("Nitro config must omit balloon:\n%s", raw)
	}
	if _, hasNet := obj["network-interfaces"]; hasNet {
		t.Fatalf("Nitro config must omit network-interfaces:\n%s", raw)
	}
	if _, hasEnclave := obj["enclave"]; !hasEnclave {
		t.Fatalf("Nitro config missing enclave block:\n%s", raw)
	}

	// Nitro argv MUST pass --enable-pci, while default KVM firecracker MUST NOT.
	nitroArgv, err := BuildArgv(cfg)
	if err != nil {
		t.Fatalf("BuildArgv(nitro): %v", err)
	}
	if !slices.Contains(nitroArgv, "--enable-pci") {
		t.Fatalf("nitro argv = %q, want --enable-pci", nitroArgv)
	}
	kvmArgv, err := firecracker.BuildArgv(cfg)
	if err != nil {
		t.Fatalf("firecracker.BuildArgv: %v", err)
	}
	if slices.Contains(kvmArgv, "--enable-pci") {
		t.Fatalf("KVM firecracker argv must never contain --enable-pci: %q", kvmArgv)
	}

	// Nitro VMM jail binds /dev/nitro_enclaves (never /dev/kvm) with NetNone and ProfileVMM.
	js := VMMJailSpec(cfg, cfg.VMMPath, nitroArgv)
	if js.Net != jail.NetNone || js.Seccomp != jail.ProfileVMM {
		t.Fatalf("VMMJailSpec net=%v seccomp=%v, want NetNone + ProfileVMM", js.Net, js.Seccomp)
	}
	hasNitroDev, hasKVMDev := false, false
	for _, b := range js.Binds {
		if b.Src == wallpins.NitroDevicePath && b.Mode == jail.BindDev {
			hasNitroDev = true
		}
		if b.Src == "/dev/kvm" {
			hasKVMDev = true
		}
	}
	if !hasNitroDev || hasKVMDev {
		t.Fatalf("VMMJailSpec binds = %+v, want /dev/nitro_enclaves (no /dev/kvm)", js.Binds)
	}

	// Below 64 MiB must be refused.
	small := cfg
	small.MemoryBytes = 32 << 20
	if _, err := BuildVmmConfig(small); err == nil {
		t.Fatal("BuildVmmConfig accepted 32 MiB memory, want error")
	}
}

func TestIsSupportedHostKernelAndReadSysfs(t *testing.T) {
	cases := []struct {
		release  string
		sysfs    SysfsInfo
		wantOK   bool
		wantInfr bool
	}{
		{"6.18.51-120.162.amzn2023.x86_64", SysfsInfo{}, true, false},
		{"6.18.51-120.163.amzn2023.aarch64", SysfsInfo{}, true, false},
		{"6.18.52-1.1.amzn2023.x86_64", SysfsInfo{}, true, false},
		{"6.19.1-1.1.amzn2023.x86_64", SysfsInfo{}, true, false},
		{"6.18.51-120.161.amzn2023.x86_64", SysfsInfo{}, false, false},
		{"6.18.50-120.200.amzn2023.x86_64", SysfsInfo{}, false, false},
		{"6.1.100-100.180.amzn2023.x86_64", SysfsInfo{}, false, false},
		{"6.18.51-custom", SysfsInfo{HasMemPool: true, HasPCIeSlots: true}, true, true},
		{"6.18.51-custom", SysfsInfo{HasMemPool: true, HasPCIeSlots: false}, false, false},
	}
	for _, tc := range cases {
		ok, infr := IsSupportedHostKernel(tc.release, tc.sysfs)
		if ok != tc.wantOK || infr != tc.wantInfr {
			t.Errorf("IsSupportedHostKernel(%q, %+v) = (%v, %v), want (%v, %v)", tc.release, tc.sysfs, ok, infr, tc.wantOK, tc.wantInfr)
		}
	}

	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "mem_pool"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "cpu_pool"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "mem_pool", "size"), []byte("4294967296\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "mem_pool", "free"), []byte("2147483648\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "pcie_slots"), []byte("16\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "cpu_pool", "cpus"), []byte("0-3,6\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	info := ReadSysfs(root)
	if !info.HasMemPool || !info.HasPCIeSlots || info.MemPoolBytes != 4294967296 || info.MemPoolFreeBytes != 2147483648 || info.PCIeSlots != 16 || info.CPUPoolCount != 5 {
		t.Fatalf("ReadSysfs = %+v", info)
	}
}

func TestProbeWithScenarios(t *testing.T) {
	ctx := context.Background()
	baseDeps := func() ProbeDeps {
		return ProbeDeps{
			GOOS:          "linux",
			GOARCH:        "amd64",
			NumCPU:        func() int { return 8 },
			KernelRelease: func() string { return "6.18.51-120.162.amzn2023.x86_64" },
			Stat:          func(p string) (os.FileInfo, error) { return fakeFileInfo{name: filepath.Base(p)}, nil },
			DeviceMeta:    func(string) DeviceMeta { return DeviceMeta{Mode: "crw-rw----", Owner: "root", Group: "root"} },
			CheckDeviceRW: func(string) error { return nil },
			ReadSysfs: func() SysfsInfo {
				return SysfsInfo{HasMemPool: true, HasPCIeSlots: true, PCIeSlots: 16, MemPoolBytes: 0}
			},
			LookPath:           func(name string) (string, error) { return "/usr/sbin/" + name, nil },
			RuntimePaths:       func() firecracker.RuntimePaths { return firecracker.RuntimePathsIn("/opt/fc") },
			GuestEFIPath:       func() string { return "/opt/fc/guest-efi" },
			VerifySHA256:       func(string, string) error { return nil },
			CurrentUser:        func() string { return "ec2-user" },
			RunCmd:             func(context.Context, string, ...string) ([]byte, error) { return []byte("Firecracker v1.18.0\n"), nil },
			LiveExecutionReady: true,
		}
	}

	// 1. Happy path.
	p := ProbeWith(ctx, baseDeps())
	if !p.OK || p.Driver != DriverName || p.Level != wall.MicroVM || p.Version != "1.18.0" {
		t.Fatalf("happy ProbeWith = %+v", p)
	}
	if p.Facts["vcpu_budget"] != "40" || p.Facts["transport"] != "pci" || p.Facts["pcie_slots"] != "16" {
		t.Fatalf("unexpected probe facts: %+v", p.Facts)
	}

	// 2. Firecracker 1.17.0 is too old for Nitro (strictly needs >= 1.18.0) and
	// Reason must not carry a second embedded Try: hint alongside Fix.
	dOldFC := baseDeps()
	dOldFC.RunCmd = func(context.Context, string, ...string) ([]byte, error) { return []byte("Firecracker v1.17.0\n"), nil }
	if p := ProbeWith(ctx, dOldFC); p.OK || !strings.Contains(p.Reason, "1.18.0") || strings.Contains(p.Reason, "Try:") {
		t.Fatalf("Firecracker 1.17.0 probe = %+v, want refusal naming 1.18.0 without embedded Try:", p)
	}

	// 3. Device present but unreadable -> actionable setfacl fix.
	dPerm := baseDeps()
	dPerm.CheckDeviceRW = func(string) error { return errors.New("permission denied") }
	if p := ProbeWith(ctx, dPerm); p.OK || !strings.Contains(p.Fix, "setfacl") || p.Facts["nitro_present"] != "true" || p.Facts["nitro_usable"] != "false" {
		t.Fatalf("unreadable device probe = %+v", p)
	}

	// 4. Missing guest-efi kernel -> clear refusal.
	dNoEFI := baseDeps()
	dNoEFI.GuestEFIPath = func() string { return "" }
	if p := ProbeWith(ctx, dNoEFI); p.OK || !strings.Contains(p.Reason, "guest-efi") {
		t.Fatalf("missing guest-efi probe = %+v", p)
	}

	// 5. Non-Linux -> refused cleanly.
	dMac := baseDeps()
	dMac.GOOS = "darwin"
	if p := ProbeWith(ctx, dMac); p.OK {
		t.Fatalf("darwin probe = %+v, want not OK", p)
	}
}

func TestClassifyStartErrorHypervisorFlags(t *testing.T) {
	rawErr := errors.New("exit status 1")
	mapped := ClassifyStartError("ERROR: Failed to query hypervisor-supported flags\n", rawErr)
	var ue *UnavailableError
	if !errors.As(mapped, &ue) || ue.ErrorCode() != "wall_unavailable" || !strings.Contains(ue.Hint, wallpins.NitroMinAL2023KernelRelease) {
		t.Fatalf("ClassifyStartError = %T %v, want UnavailableError naming %s", mapped, mapped, wallpins.NitroMinAL2023KernelRelease)
	}
}

type fakeNitroRunner struct {
	gotCfg  VmmConfig
	gotArgv []string
	gotJail jail.Spec
	stopped bool
	killed  bool
	exitCh  chan wall.Exit
	startFn func() (net.Conn, error)
}

func (f *fakeNitroRunner) Start(_ context.Context, cfg VmmConfig, argv []string, js jail.Spec) (net.Conn, error) {
	f.gotCfg = cfg
	f.gotArgv = argv
	f.gotJail = js
	if f.startFn != nil {
		return f.startFn()
	}
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func (f *fakeNitroRunner) Stop(context.Context, time.Duration) error {
	f.stopped = true
	select {
	case f.exitCh <- wall.Exit{Code: 0}:
	default:
	}
	return nil
}

func (f *fakeNitroRunner) Kill() error {
	f.killed = true
	select {
	case f.exitCh <- wall.Exit{Code: 137, Signal: "SIGKILL"}:
	default:
	}
	return nil
}

func (f *fakeNitroRunner) Wait() wall.Exit { return <-f.exitCh }

func TestSandboxStubRefusalAndFakeRunnerLifecycle(t *testing.T) {
	cfg := validTestConfig(t)
	ctx := context.Background()

	// 1. Default stub (Runner == nil) refuses cleanly with wall_unavailable and Try hint.
	stub := NewSandbox(SandboxOptions{Config: cfg})
	if stub.Abilities().Freeze {
		t.Fatal("Nitro Sandbox Abilities().Freeze must be false")
	}
	_, err := stub.Start(ctx)
	var ue *UnavailableError
	if !errors.As(err, &ue) || ue.ErrorCode() != "wall_unavailable" || ue.ErrorHint() == "" {
		t.Fatalf("stub Start err = %T %v, want UnavailableError with Try hint", err, err)
	}
	if _, err := (Driver{}).Open(ctx, t.TempDir()); !errors.As(err, &ue) || ue.ErrorCode() != "wall_unavailable" {
		t.Fatalf("Driver.Open err = %T %v, want UnavailableError", err, err)
	}

	// 2. Fake Runner receives PCI argv, Nitro enclave JSON and /dev/nitro_enclaves jail.
	runner := &fakeNitroRunner{exitCh: make(chan wall.Exit, 1)}
	sb := NewSandbox(SandboxOptions{Config: cfg, Runner: runner})
	conn, err := sb.Start(ctx)
	if err != nil {
		t.Fatalf("fake Start: %v", err)
	}
	_ = conn.Close()
	if !slices.Contains(runner.gotArgv, "--enable-pci") {
		t.Fatalf("runner got argv %q, want --enable-pci", runner.gotArgv)
	}
	if runner.gotCfg.Enclave == nil || runner.gotCfg.Enclave.EnclaveType != "Nitro" {
		t.Fatalf("runner got config %+v, want Nitro enclave", runner.gotCfg)
	}
	if err := sb.Stop(ctx, time.Second); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if !runner.stopped {
		t.Fatal("Stop did not delegate to runner")
	}
	if ex := sb.Wait(); ex.Code != 0 {
		t.Fatalf("Wait = %+v, want code 0", ex)
	}
	if err := sb.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}

	// 3. Fake Runner returning hypervisor flags error is mapped to wall_unavailable.
	flagRunner := &fakeNitroRunner{
		exitCh: make(chan wall.Exit, 1),
		startFn: func() (net.Conn, error) {
			return nil, errors.New("Failed to query hypervisor-supported flags")
		},
	}
	sb2 := NewSandbox(SandboxOptions{Config: cfg, Runner: flagRunner})
	if _, err := sb2.Start(ctx); !errors.As(err, &ue) || ue.ErrorCode() != "wall_unavailable" {
		t.Fatalf("hypervisor flags err = %T %v, want UnavailableError", err, err)
	}
}

func TestDriversOrderNitroAheadOfCHVAndFirecracker(t *testing.T) {
	// Verify nitro precedes chv and firecracker when wall.SortDrivers orders them.
	drivers := wall.SortDrivers([]wall.Driver{chv.Driver{}, firecracker.Driver{}, Driver{}})
	pos := map[string]int{}
	for i, d := range drivers {
		pos[d.Name()] = i
	}
	if pos[DriverName] >= pos[chv.DriverName] || pos[chv.DriverName] >= pos[firecracker.DriverName] {
		t.Fatalf("unexpected microvm driver order: %+v", pos)
	}
}

func TestReadSysfsZeroFreePoolNotOverwritten(t *testing.T) {
	for _, freeFile := range []string{"available", "free_bytes", "free"} {
		t.Run(freeFile, func(t *testing.T) {
			root := t.TempDir()
			memDir := filepath.Join(root, "mem_pool")
			if err := os.MkdirAll(memDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(memDir, "size"), []byte("17179869184\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(memDir, freeFile), []byte("0\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			got := ReadSysfs(root)
			if got.MemPoolBytes != 17179869184 {
				t.Fatalf("MemPoolBytes = %d, want 17179869184", got.MemPoolBytes)
			}
			if got.MemPoolFreeBytes != 0 {
				t.Fatalf("MemPoolFreeBytes = %d with %s=0, want 0 (full pool must not look free)", got.MemPoolFreeBytes, freeFile)
			}
		})
	}
}

func TestNitroAccessFixQuoting(t *testing.T) {
	cases := []struct {
		name       string
		user       string
		hasSetfacl bool
		want       string
	}{
		{name: "empty user", user: "", hasSetfacl: true, want: `sudo setfacl -m u:"$USER":rw /dev/nitro_enclaves`},
		{name: "dollar USER", user: "$USER", hasSetfacl: true, want: `sudo setfacl -m u:"$USER":rw /dev/nitro_enclaves`},
		{name: "normal user", user: "ec2-user", hasSetfacl: true, want: "sudo setfacl -m u:ec2-user:rw /dev/nitro_enclaves"},
		{name: "user with space", user: "my user", hasSetfacl: true, want: "sudo setfacl -m 'u:my user:rw' /dev/nitro_enclaves"},
		{name: "user with quote", user: "o'neil", hasSetfacl: true, want: `sudo setfacl -m 'u:o'\''neil:rw' /dev/nitro_enclaves`},
		{name: "user with colon", user: "a:b", hasSetfacl: true, want: "sudo setfacl -m 'u:a:b:rw' /dev/nitro_enclaves"},
		{name: "missing setfacl", user: "ec2-user", hasSetfacl: false, want: "install the acl package (sudo dnf install -y acl) so setfacl can grant access to /dev/nitro_enclaves"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := nitroAccessFix(tc.user, tc.hasSetfacl); got != tc.want {
				t.Fatalf("nitroAccessFix(%q, %v) = %q, want %q", tc.user, tc.hasSetfacl, got, tc.want)
			}
		})
	}
}

func TestCheckVersionFloorRejectsPrerelease(t *testing.T) {
	if err := CheckVersionFloor("1.18.0-rc1"); err == nil {
		t.Fatal("CheckVersionFloor(1.18.0-rc1) = nil, want error (prerelease < 1.18.0)")
	}
	if err := CheckVersionFloor("v1.18.0"); err != nil {
		t.Fatalf("CheckVersionFloor(v1.18.0) = %v, want nil", err)
	}
	if err := CheckVersionFloor("1.19.0-rc1"); err != nil {
		t.Fatalf("CheckVersionFloor(1.19.0-rc1) = %v, want nil", err)
	}
}

func TestProbeVMMVersionErrorsAndDefaultProbeNotReady(t *testing.T) {
	ctx := context.Background()
	makeDeps := func() ProbeDeps {
		return ProbeDeps{
			GOOS:          "linux",
			GOARCH:        "amd64",
			NumCPU:        func() int { return 8 },
			KernelRelease: func() string { return "6.18.51-120.162.amzn2023.x86_64" },
			Stat:          func(p string) (os.FileInfo, error) { return fakeFileInfo{name: filepath.Base(p)}, nil },
			DeviceMeta:    func(string) DeviceMeta { return DeviceMeta{Mode: "crw-rw----", Owner: "root", Group: "root"} },
			CheckDeviceRW: func(string) error { return nil },
			ReadSysfs: func() SysfsInfo {
				return SysfsInfo{HasMemPool: true, HasPCIeSlots: true, PCIeSlots: 16}
			},
			LookPath:     func(name string) (string, error) { return "/usr/sbin/" + name, nil },
			RuntimePaths: func() firecracker.RuntimePaths { return firecracker.RuntimePathsIn("/opt/fc") },
			GuestEFIPath: func() string { return "/opt/fc/guest-efi" },
			VerifySHA256: func(string, string) error { return nil },
			CurrentUser:  func() string { return "ec2-user" },
			RunCmd:       func(context.Context, string, ...string) ([]byte, error) { return []byte("Firecracker v1.18.0\n"), nil },
		}
	}

	// Default production probe must not report OK while Start refuses with Runner == nil.
	if p := ProbeWith(ctx, makeDeps()); p.OK || !strings.Contains(p.Reason, "not yet verified on live EC2 hardware") {
		t.Fatalf("default production ProbeWith = %+v, want OK=false with EC2 unavailability reason", p)
	}

	// Failed --version command (for example noexec) must fail the probe instead
	// of fabricating the pinned version.
	dFail := makeDeps()
	dFail.LiveExecutionReady = true
	dFail.RunCmd = func(context.Context, string, ...string) ([]byte, error) {
		return nil, errors.New("fork/exec: permission denied")
	}
	if p := ProbeWith(ctx, dFail); p.OK || p.Version != "" || !strings.Contains(p.Reason, "permission denied") {
		t.Fatalf("failed RunCmd probe = %+v, want OK=false with RunCmd error and empty Version", p)
	}

	// Unparseable --version output must fail the probe.
	dBadOut := makeDeps()
	dBadOut.LiveExecutionReady = true
	dBadOut.RunCmd = func(context.Context, string, ...string) ([]byte, error) {
		return []byte("not a firecracker version\n"), nil
	}
	if p := ProbeWith(ctx, dBadOut); p.OK || p.Version != "" {
		t.Fatalf("unparseable --version probe = %+v, want OK=false and empty Version", p)
	}
}

func TestAbilitiesSkipsReflinkWhenSessionDiskEmpty(t *testing.T) {
	if got := sessionDiskDir(""); got != "" {
		t.Fatalf("sessionDiskDir(\"\") = %q, want empty", got)
	}
	sb := NewSandbox(SandboxOptions{Config: firecracker.VMConfig{SessionDiskPath: ""}})
	if ab := sb.Abilities(); ab.Reflink {
		t.Fatalf("Abilities().Reflink = true with empty SessionDiskPath, want false")
	}
}

func TestDriverPrepareStartReturnsWallUnavailable(t *testing.T) {
	ctx := context.Background()
	sb, err := (Driver{}).Prepare(ctx, wall.Spec{ID: "nprep1"})
	if err != nil {
		t.Fatalf("Driver.Prepare: %v", err)
	}
	_, err = sb.Start(ctx)
	var ue *UnavailableError
	if !errors.As(err, &ue) || ue.ErrorCode() != "wall_unavailable" {
		t.Fatalf("Prepare+Start err = %T (%v), want UnavailableError(wall_unavailable)", err, err)
	}
}

func TestNormalizeMemoryMiBHintRecommendsSessionMinimum(t *testing.T) {
	if _, err := NormalizeMemoryMiB(32 << 20); err == nil || !strings.Contains(err.Error(), "256M") {
		t.Fatalf("NormalizeMemoryMiB(32M) err = %v, want hint recommending 256M", err)
	}
	if _, err := NormalizeMemoryMiB(0); err == nil || !strings.Contains(err.Error(), "256M") {
		t.Fatalf("NormalizeMemoryMiB(0) err = %v, want hint recommending 256M", err)
	}
}
