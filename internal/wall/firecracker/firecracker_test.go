package firecracker

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/jail"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
	"github.com/iamlakshya/simstim/internal/wallpins"
)

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestPinsMatchSupplyLock(t *testing.T) {
	lock, err := supply.LoadLock(filepath.Join("..", "..", "..", "guest", "supply.lock"))
	if err != nil {
		t.Fatalf("LoadLock: %v", err)
	}
	vmm, err := lock.FindVMM(DriverName)
	if err != nil {
		t.Fatalf("FindVMM(firecracker): %v", err)
	}
	if vmm.Version != PinnedVMMVersion {
		t.Fatalf("lock firecracker version = %q, want %q", vmm.Version, PinnedVMMVersion)
	}
	if vmm.AdvisoryFloor != AdvisoryFloor {
		t.Fatalf("lock advisory_floor = %q, want %q", vmm.AdvisoryFloor, AdvisoryFloor)
	}
	if want := wallpins.FirecrackerHostKernelsConstraint(); vmm.HostKernel != want {
		t.Fatalf("lock host_kernel = %q, want %q", vmm.HostKernel, want)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		pin, err := PinsForArch(arch)
		if err != nil {
			t.Fatalf("PinsForArch(%s): %v", arch, err)
		}
		lockBin, lockRem, err := vmm.BinaryFor(arch)
		if err != nil {
			t.Fatalf("BinaryFor(%s): %v", arch, err)
		}
		if !lockRem.IsEmpty() {
			t.Errorf("%s firecracker unexpectedly sets remote pin", arch)
		}
		if pin.VMM.URL != lockBin.URL || pin.VMM.SHA256 != lockBin.SHA256 || pin.VMM.Size != lockBin.Size ||
			pin.VMM.ArchiveSHA256 != lockBin.ArchiveSHA256 || pin.VMM.ArchiveSize != lockBin.ArchiveSize ||
			pin.VMM.ArchiveMember != lockBin.ArchiveMember {
			t.Errorf("%s VMM pin disagrees with guest/supply.lock:\n got: %+v\nwant: %+v", arch, pin.VMM, lockBin)
		}
	}
}

func TestBuildVmmConfigAndArgvNeverEnablesPCIByDefault(t *testing.T) {
	toolsHash := strings.Repeat("a", 64)
	imgHash := strings.Repeat("b", 64)
	cfg := VMConfig{
		VMMPath:         "/opt/fc/firecracker",
		ConfigPath:      "/tmp/sess/fc.json",
		APISocket:       "/tmp/sess/vmm.sock",
		VsockSocket:     "/tmp/sess/v.sock",
		KernelPath:      "/opt/fc/vmlinux",
		CPUs:            2,
		MemoryBytes:     1 << 30,
		Tools:           microvm.DiskVerity{Path: "/opt/fc/tools.erofs", RootHash: toolsHash, DataBlocks: 100, FSType: "erofs"},
		Image:           &microvm.DiskVerity{Path: "/opt/fc/rootfs.img", RootHash: imgHash, DataBlocks: 2048, HasSuperblock: true},
		AgentsDiskPath:  "/opt/fc/agents.erofs",
		SessionDiskPath: "/tmp/sess/disk.img",
		InitArgs:        []string{"wall-init", "--sudo"},
	}

	raw, err := MarshalVmmConfig(cfg)
	if err != nil {
		t.Fatalf("MarshalVmmConfig: %v", err)
	}
	if strings.Contains(string(raw), "network-interfaces") {
		t.Fatalf("fc.json unexpectedly configures network interfaces:\n%s", raw)
	}

	var parsed VmmConfig
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal fc.json: %v", err)
	}
	if parsed.BootSource.KernelImagePath != cfg.KernelPath {
		t.Errorf("kernel_image_path = %q, want %q", parsed.BootSource.KernelImagePath, cfg.KernelPath)
	}
	for _, want := range []string{
		"reboot=k", "panic=1", "pci=off", "8250.nr_uarts=0",
		"root=/dev/dm-0", "dm-mod.create=", "-- wall-init --sudo --poweroff-reboot --agents-dev=vdc --session-dev=vdd",
	} {
		if !strings.Contains(parsed.BootSource.BootArgs, want) {
			t.Errorf("boot_args missing %q:\n%s", want, parsed.BootSource.BootArgs)
		}
	}
	if len(parsed.Drives) != 4 {
		t.Fatalf("drives len = %d, want 4", len(parsed.Drives))
	}
	wantDrives := []struct {
		id    string
		ro    bool
		cache string
	}{
		{"tools", true, "Unsafe"},
		{"image", true, "Unsafe"},
		{"agents", true, "Unsafe"},
		{"session", false, "Writeback"},
	}
	for i, w := range wantDrives {
		d := parsed.Drives[i]
		if d.DriveID != w.id || d.IsReadOnly != w.ro || d.IsRootDevice || d.CacheType != w.cache || d.IOEngine != "Sync" {
			t.Errorf("drive[%d] = %+v, want id=%s ro=%v root=false cache=%s io=Sync", i, d, w.id, w.ro, w.cache)
		}
	}
	if parsed.MachineConfig.VCPUCount != 2 || parsed.MachineConfig.MemSizeMiB != 1024 || parsed.MachineConfig.SMT {
		t.Errorf("machine-config = %+v", parsed.MachineConfig)
	}
	if parsed.Vsock.GuestCID != microvm.DefaultVsockCID || parsed.Vsock.UDSPath != cfg.VsockSocket {
		t.Errorf("vsock = %+v", parsed.Vsock)
	}
	if parsed.Balloon == nil || !parsed.Balloon.FreePageReporting || !parsed.Balloon.DeflateOnOOM {
		t.Errorf("balloon = %+v", parsed.Balloon)
	}
	if parsed.Entropy == nil {
		t.Errorf("entropy device missing")
	}

	// Default MMIO argv must NEVER include --enable-pci (spec 21.5).
	argv, err := BuildArgv(cfg)
	if err != nil {
		t.Fatalf("BuildArgv(MMIO): %v", err)
	}
	if slices.Contains(argv, "--enable-pci") {
		t.Fatalf("MMIO BuildArgv unexpectedly passed --enable-pci: %v", argv)
	}
	wantMMIO := []string{"--config-file", cfg.ConfigPath, "--api-sock", cfg.APISocket}
	if !slices.Equal(argv, wantMMIO) {
		t.Fatalf("MMIO argv = %v, want %v", argv, wantMMIO)
	}

	// NewSandbox without AllowPCI forces MMIO even if TransportPCI was requested.
	cfgPCI := cfg
	cfgPCI.Transport = TransportPCI
	sb := NewSandbox(SandboxOptions{Config: cfgPCI})
	if sb.opts.Config.Transport != TransportMMIO {
		t.Fatalf("firecracker Sandbox allowed PCI without AllowPCI: transport=%q", sb.opts.Config.Transport)
	}

	// Shared client/BuildArgv supports TransportPCI for P6.4 nitro.
	pciArgv, err := BuildArgv(cfgPCI)
	if err != nil {
		t.Fatalf("BuildArgv(PCI): %v", err)
	}
	if !slices.Contains(pciArgv, "--enable-pci") {
		t.Fatalf("PCI BuildArgv missing --enable-pci: %v", pciArgv)
	}
	pciCfg, err := BuildVmmConfig(cfgPCI)
	if err != nil {
		t.Fatalf("BuildVmmConfig(PCI): %v", err)
	}
	if strings.Contains(pciCfg.BootSource.BootArgs, "pci=off") {
		t.Errorf("PCI boot_args must not include pci=off: %s", pciCfg.BootSource.BootArgs)
	}

	// Jail spec confines Firecracker directly in internal/jail (never Firecracker's jailer).
	js := VMMJailSpec(cfg, cfg.VMMPath, argv)
	if len(js.Argv) == 0 || js.Argv[0] != cfg.VMMPath || slices.Contains(js.Argv, "jailer") || slices.Contains(js.Argv, "--enable-pci") {
		t.Fatalf("unexpected VMMJailSpec argv: %v", js.Argv)
	}
	bwrapArgs, err := jail.BuildBwrapArgs(js)
	if err != nil {
		t.Fatalf("jail.BuildBwrapArgs: %v", err)
	}
	joined := strings.Join(bwrapArgs, " ")
	for _, want := range []string{"--unshare-net", "--ro-bind " + cfg.ConfigPath + " " + cfg.ConfigPath, "--dev-bind /dev/kvm /dev/kvm"} {
		if !strings.Contains(joined, want) {
			t.Errorf("bwrap jail args missing %q:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "--enable-pci") || strings.Contains(joined, "jailer") {
		t.Errorf("bwrap jail args unexpectedly contain --enable-pci or jailer:\n%s", joined)
	}
}

func TestVersionFloorAndManifestRefusal(t *testing.T) {
	for _, okVer := range []string{"1.17.0", "1.17.1", "1.18.0", "v1.18.0", "2.0.0"} {
		if err := CheckVersionFloor(okVer); err != nil {
			t.Errorf("CheckVersionFloor(%q) unexpectedly failed: %v", okVer, err)
		}
	}
	for _, badVer := range []string{"1.16.1", "1.16.0", "1.15.2", "0.25.0", "1.17.0-rc1", "1.17.0-alpha", "1.17.0-beta.1", "", "not-a-version"} {
		if err := CheckVersionFloor(badVer); err == nil || !strings.Contains(err.Error(), "Try:") {
			t.Errorf("CheckVersionFloor(%q) = %v, want refusal with Try:", badVer, err)
		}
	}
}

func TestProbeWithKernelsKVMAndVersionFloor(t *testing.T) {
	dir := t.TempDir()
	rp := RuntimePathsIn(dir)
	for _, p := range []string{rp.VMM, rp.Kernel, rp.Tools, rp.Tools + ".json"} {
		if err := os.WriteFile(p, []byte("stub"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	makeDeps := func(kernel, verOut string) ProbeDeps {
		return ProbeDeps{
			GOOS:          "linux",
			GOARCH:        "amd64",
			KernelRelease: func() string { return kernel },
			Stat: func(p string) (os.FileInfo, error) {
				if p == microvm.DevKVMPath || p == "/sbin/mkfs.ext4" {
					return os.Stat(rp.VMM)
				}
				return os.Stat(p)
			},
			CheckKVMRW:   func(string) error { return nil },
			LookPath:     func(name string) (string, error) { return "/sbin/" + name, nil },
			RuntimePaths: func() RuntimePaths { return rp },
			VerifySHA256: func(string, string) error { return nil },
			DetectVirt:   func(context.Context) string { return "kvm" },
			CurrentUser:  func() string { return "dev" },
			RunCmd: func(context.Context, string, ...string) ([]byte, error) {
				return []byte(verOut), nil
			},
		}
	}

	ctx := context.Background()
	for _, k := range []string{"5.10.220-1", "6.1.120+deb12-amd64", "6.18.62-generic"} {
		p := ProbeWith(ctx, makeDeps(k, "Firecracker v1.18.0\n"))
		if !p.OK || p.Driver != DriverName || p.Version != "1.18.0" || p.Facts["transport"] != "mmio" {
			t.Errorf("ProbeWith(%s) = %+v, want OK 1.18.0 mmio", k, p)
		}
	}
	for _, k := range []string{"5.15.0-1", "6.6.50-lts", "6.8.0-45-generic", "6.12.118+deb13-cloud-amd64"} {
		p := ProbeWith(ctx, makeDeps(k, "Firecracker v1.18.0\n"))
		if p.OK || p.Facts["kernel_supported"] != "false" {
			t.Errorf("ProbeWith(%s) = %+v, want unsupported kernel failure", k, p)
		}
	}

	// Refuse Firecracker below 1.17.0 (CVE-2026-122192).
	pOld := ProbeWith(ctx, makeDeps("6.1.120", "Firecracker v1.16.1\n"))
	if pOld.OK || !strings.Contains(pOld.Reason, "1.17.0") {
		t.Fatalf("ProbeWith(1.16.1) = %+v, want refusal citing 1.17.0", pOld)
	}

	// Refuse when firecracker --version fails or returns unparseable output.
	dExecErr := makeDeps("6.1.120", "")
	dExecErr.RunCmd = func(context.Context, string, ...string) ([]byte, error) {
		return nil, errors.New("exec format error")
	}
	if p := ProbeWith(ctx, dExecErr); p.OK || !strings.Contains(p.Reason, "--version") {
		t.Fatalf("ProbeWith(--version error) = %+v, want failure", p)
	}
	if p := ProbeWith(ctx, makeDeps("6.1.120", "unexpected garbage output\n")); p.OK || !strings.Contains(p.Reason, "--version") {
		t.Fatalf("ProbeWith(garbage --version) = %+v, want failure", p)
	}

	// Non-Linux rejected.
	dDarwin := makeDeps("6.1.120", "Firecracker v1.18.0\n")
	dDarwin.GOOS = "darwin"
	if p := ProbeWith(ctx, dDarwin); p.OK {
		t.Fatalf("darwin probe unexpectedly passed: %+v", p)
	}

	// Unusable /dev/kvm returns actionable fix.
	dPerm := makeDeps("6.1.120", "Firecracker v1.18.0\n")
	dPerm.CheckKVMRW = func(string) error { return errors.New("permission denied") }
	if p := ProbeWith(ctx, dPerm); p.OK || !strings.Contains(p.Fix, "usermod -aG kvm") {
		t.Fatalf("unusable KVM probe = %+v, want kvm fix", p)
	}

	// Removing tools.erofs still passes probe with tools=auto (built on launch).
	if err := os.Remove(rp.Tools); err != nil {
		t.Fatal(err)
	}
	pAuto := ProbeWith(ctx, makeDeps("6.1.120", "Firecracker v1.18.0\n"))
	if !pAuto.OK || pAuto.Facts["tools"] != "auto" {
		t.Fatalf("probe without prebuilt tools = %+v, want OK with tools=auto", pAuto)
	}

	// Tampered guest kernel fails probe closed on SHA-256 verification.
	dBadKern := makeDeps("6.1.120", "Firecracker v1.18.0\n")
	dBadKern.VerifySHA256 = func(path, _ string) error {
		if path == rp.Kernel {
			return errors.New("SHA-256 mismatch")
		}
		return nil
	}
	if p := ProbeWith(ctx, dBadKern); p.OK || !strings.Contains(p.Reason, "SHA-256 verification") {
		t.Fatalf("probe with bad kernel SHA-256 = %+v, want failure", p)
	}

	// Removing kernel fails probe with exact wall install firecracker fix.
	if err := os.Remove(rp.Kernel); err != nil {
		t.Fatal(err)
	}
	pNoKern := ProbeWith(ctx, makeDeps("6.1.120", "Firecracker v1.18.0\n"))
	if pNoKern.OK || pNoKern.Fix != brand.HostBinary+" wall install firecracker" {
		t.Fatalf("probe without kernel = %+v, want firecracker install fix", pNoKern)
	}
}

func TestResolveRuntimeBundleForHelperMatchesUpgradedHelper(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	tmp := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))

	rp := DefaultRuntimePaths()
	if err := os.MkdirAll(rp.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{rp.VMM, rp.Kernel} {
		if err := os.WriteFile(p, []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	helperA := filepath.Join(tmp, "helper-a")
	helperB := filepath.Join(tmp, "helper-b")
	if err := os.WriteFile(helperA, []byte("#!/bin/sh\necho fc-helper-A\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(helperB, []byte("#!/bin/sh\necho fc-helper-B\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	bA, err := ResolveRuntimeBundleForHelper(ctx, "", helperA)
	if err != nil {
		t.Fatalf("ResolveRuntimeBundleForHelper(A): %v", err)
	}
	shaA, _ := microvm.FileSHA256(helperA)
	if want := microvm.ToolsImagePath(paths.ToolsImagesDir(), shaA); bA.Tools.Path != want {
		t.Fatalf("bA.Tools.Path = %q, want %q", bA.Tools.Path, want)
	}

	bB, err := ResolveRuntimeBundleForHelper(ctx, "", helperB)
	if err != nil {
		t.Fatalf("ResolveRuntimeBundleForHelper(B): %v", err)
	}
	shaB, _ := microvm.FileSHA256(helperB)
	if want := microvm.ToolsImagePath(paths.ToolsImagesDir(), shaB); bB.Tools.Path != want {
		t.Fatalf("bB.Tools.Path = %q, want %q", bB.Tools.Path, want)
	}
	if bB.Tools.RootHash == bA.Tools.RootHash {
		t.Fatalf("expected distinct Firecracker tools images after helper upgrade")
	}
}

func TestClientGetInstanceInfoAndSendCtrlAltDel(t *testing.T) {
	// Short socket path for macOS sun_path length compatibility.
	tmp := testhome.TempDir(t, "fc")
	sock := filepath.Join(tmp, "fc.sock")

	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var cadCalls atomic.Int32
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/":
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"id":"test","state":"Running","vmm_version":"1.18.0","app_name":"Firecracker"}`)
			case r.Method == http.MethodPut && r.URL.Path == "/actions":
				body, _ := io.ReadAll(r.Body)
				if !strings.Contains(string(body), "SendCtrlAltDel") {
					http.Error(w, "bad action", http.StatusBadRequest)
					return
				}
				cadCalls.Add(1)
				w.WriteHeader(http.StatusNoContent)
			default:
				http.NotFound(w, r)
			}
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cl := NewClient(sock, TransportMMIO)
	info, err := cl.GetInstanceInfo(ctx)
	if err != nil {
		t.Fatalf("GetInstanceInfo: %v", err)
	}
	if info.State != "Running" || info.VMMVersion != "1.18.0" {
		t.Fatalf("info = %+v", info)
	}
	if err := cl.SendCtrlAltDel(ctx); err != nil {
		t.Fatalf("SendCtrlAltDel: %v", err)
	}
	if cadCalls.Load() != 1 {
		t.Fatalf("SendCtrlAltDel calls = %d, want 1", cadCalls.Load())
	}
}

func TestDriverOpenAcceptsSessionDirAndStopKillReportErrors(t *testing.T) {
	tmp := testhome.TempDir(t, "fcopen")
	runDir := filepath.Join(tmp, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_RUNTIME_DIR", runDir)
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))

	id := "fcopen23"
	apiSock := paths.VMMSocket(id)
	if err := os.MkdirAll(filepath.Dir(apiSock), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", apiSock)
	if err != nil {
		t.Fatal(err)
	}
	var slowInfo atomic.Bool
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/":
				if slowInfo.Load() {
					select {
					case <-r.Context().Done():
						return
					case <-time.After(time.Second):
					}
				}
				_, _ = io.WriteString(w, `{"id":"fcopen23","state":"Running","vmm_version":"1.18.0"}`)
			case r.Method == http.MethodPut && r.URL.Path == "/actions":
				// Acknowledge Ctrl+Alt+Del without actually exiting so Stop hits grace expiry.
				w.WriteHeader(http.StatusNoContent)
			default:
				http.NotFound(w, r)
			}
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	ctx := context.Background()
	sb, err := (Driver{}).Open(ctx, paths.SessionDir(id))
	if err != nil {
		t.Fatalf("Driver.Open(sessionDir): %v", err)
	}
	if err := sb.Stop(ctx, 150*time.Millisecond); err == nil {
		t.Fatal("OpenedSandbox.Stop returned nil even though microvm kept answering after grace")
	}
	// Cancelling ctx while VMM is still alive (pre-cancelled, during poll wait,
	// and while GetInstanceInfo is in flight) must return ctx.Err(), never nil.
	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()
	if err := sb.Stop(cctx, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("OpenedSandbox.Stop with cancelled ctx = %v, want context.Canceled", err)
	}
	dctx, dcancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer dcancel()
	if err := sb.Stop(dctx, time.Second); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("OpenedSandbox.Stop with timed-out ctx = %v, want context.DeadlineExceeded", err)
	}
	slowInfo.Store(true)
	inFlightCtx, inFlightCancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer inFlightCancel()
	if err := sb.Stop(inFlightCtx, time.Second); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("OpenedSandbox.Stop with timeout during GetInstanceInfo = %v, want context.DeadlineExceeded", err)
	}
	if err := sb.Kill(); !errors.Is(err, microvm.ErrOpenedKillUnsupported) {
		t.Fatalf("OpenedSandbox.Kill = %v, want ErrOpenedKillUnsupported", err)
	}
}

func TestDriverPrepareErrorsWhenRuntimeMissingAndCarriesDataBlocks(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	tmp := t.TempDir()
	runDir := filepath.Join(tmp, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	if _, err := (Driver{}).Prepare(context.Background(), wall.Spec{ID: "fcprep1"}); err == nil {
		t.Fatal("Driver.Prepare succeeded when firecracker runtime is not installed")
	}

	rp := DefaultRuntimePaths()
	if err := os.MkdirAll(rp.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{rp.VMM, rp.Kernel} {
		if err := os.WriteFile(p, []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	helper := filepath.Join(tmp, "fake-helper")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	sb, err := (Driver{}).Prepare(context.Background(), wall.Spec{
		ID:     "fcprep2",
		Helper: helper,
		Image: &wall.ImageRef{
			Path:       filepath.Join(tmp, "rootfs.img"),
			RootHash:   strings.Repeat("b", 64),
			DataBlocks: 512,
		},
	})
	if err != nil {
		t.Fatalf("Driver.Prepare: %v", err)
	}
	fcSB, ok := sb.(*Sandbox)
	if !ok {
		t.Fatalf("expected *Sandbox, got %T", sb)
	}
	if fcSB.opts.Config.Image == nil || fcSB.opts.Config.Image.DataBlocks != 512 {
		t.Fatalf("prepared Image = %+v, want DataBlocks=512", fcSB.opts.Config.Image)
	}
	if _, err := MarshalVmmConfig(fcSB.opts.Config); err != nil {
		t.Fatalf("MarshalVmmConfig on prepared config: %v", err)
	}
}

func TestExtractVerifiedGzipTarMemberAndTamperRejection(t *testing.T) {
	dir := t.TempDir()
	binContent := []byte("#!/bin/sh\necho Firecracker v1.18.0\n")
	member := "release-v1.18.0-x86_64/firecracker-v1.18.0-x86_64"

	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	if err := tw.WriteHeader(&tar.Header{
		Name:     member,
		Mode:     0o755,
		Size:     int64(len(binContent)),
		Typeflag: tar.TypeReg,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(binContent); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	archiveBytes := buf.Bytes()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(archiveBytes)
	}))
	defer srv.Close()

	pin := ArchiveBinaryPin{
		URL:           srv.URL + "/firecracker.tgz",
		ArchiveSHA256: shaHex(archiveBytes),
		ArchiveSize:   int64(len(archiveBytes)),
		ArchiveMember: member,
		SHA256:        shaHex(binContent),
		Size:          int64(len(binContent)),
	}
	dst := filepath.Join(dir, "firecracker")
	if err := ensurePinnedFirecracker(context.Background(), srv.Client(), dst, pin); err != nil {
		t.Fatalf("ensurePinnedFirecracker: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || !bytes.Equal(got, binContent) {
		t.Fatalf("extracted binary mismatch: err=%v", err)
	}

	// Wrong binary SHA-256 fails extraction cleanly without installing dst2.
	badPin := pin
	badPin.SHA256 = strings.Repeat("0", 64)
	dst2 := filepath.Join(dir, "firecracker-bad")
	if err := ensurePinnedFirecracker(context.Background(), srv.Client(), dst2, badPin); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("tampered pin err = %v, want SHA-256 failure", err)
	}
	if _, err := os.Stat(dst2); !os.IsNotExist(err) {
		t.Fatalf("tampered binary should not exist at %s", dst2)
	}
}

func TestSandboxFakeVMMLifecycle(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("fake POSIX shell VMM test runs on Linux")
	}
	tmp := testhome.TempDir(t, "fc")

	argsFile := filepath.Join(tmp, "vmm.args")
	vsockPath := filepath.Join(tmp, "v.sock")
	apiSockPath := filepath.Join(tmp, "fc.sock")
	cfgPath := filepath.Join(tmp, "fc.json")
	kernelPath := filepath.Join(tmp, "vmlinux")
	toolsPath := filepath.Join(tmp, "tools.erofs")
	if err := os.WriteFile(kernelPath, []byte("kern"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(toolsPath, []byte("tools"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Serve a mock hybrid vsock listener so Sandbox.Start completes CONNECT 1024.
	vln, err := net.Listen("unix", vsockPath)
	if err != nil {
		t.Fatal(err)
	}
	// Remove after listen? No: Sandbox.Start removes stale vsockPath first, so
	// let the fake VMM script listen or have a goroutine wait until Start creates it.
	_ = vln.Close()

	// Fake VMM script records its argv and sleeps until SIGTERM/SIGKILL.
	vmmScript := filepath.Join(tmp, "fake-fc.sh")
	scriptBody := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsFile + "\n" +
		"trap 'exit 0' TERM INT\n" +
		"while true; do sleep 1; done\n"
	if err := os.WriteFile(vmmScript, []byte(scriptBody), 0o700); err != nil {
		t.Fatal(err)
	}

	// Wait for Start to clear vsockPath, then bind the mock vsock listener.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(argsFile); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		ln, err := net.Listen("unix", vsockPath)
		if err != nil {
			return
		}
		defer ln.Close()
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		br := bufio.NewReader(conn)
		line, err := br.ReadString('\n')
		if err == nil && strings.TrimSpace(line) == "CONNECT 1024" {
			_, _ = io.WriteString(conn, "OK 42000\n")
			_, _ = io.Copy(io.Discard, br)
		}
	}()

	sb := NewSandbox(SandboxOptions{
		Config: VMConfig{
			VMMPath:     vmmScript,
			ConfigPath:  cfgPath,
			APISocket:   apiSockPath,
			VsockSocket: vsockPath,
			KernelPath:  kernelPath,
			CPUs:        2,
			MemoryBytes: 512 << 20,
			Tools:       microvm.DiskVerity{Path: toolsPath, RootHash: strings.Repeat("c", 64), DataBlocks: 16, FSType: "erofs"},
			Transport:   TransportPCI, // must be stripped because AllowPCI is false
		},
		DisableJail:   true,
		BootTimeout:   5 * time.Second,
		VsockInterval: 25 * time.Millisecond,
	})

	conn, err := sb.Start(ctx)
	if err != nil {
		t.Fatalf("Sandbox.Start: %v", err)
	}
	_ = conn.Close()

	rawArgs, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("read recorded VMM args: %v", err)
	}
	if strings.Contains(string(rawArgs), "--enable-pci") {
		t.Fatalf("firecracker Sandbox passed --enable-pci: %q", string(rawArgs))
	}
	if !strings.Contains(string(rawArgs), cfgPath) || !strings.Contains(string(rawArgs), apiSockPath) {
		t.Fatalf("recorded VMM args missing config or api sock: %q", string(rawArgs))
	}

	fi, err := os.Stat(cfgPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("fc.json stat = (%v, %v), want mode 0600", fi, err)
	}
	if err := sb.Stop(ctx, 2*time.Second); err != nil {
		t.Fatalf("Sandbox.Stop: %v", err)
	}
	if err := sb.Destroy(); err != nil {
		t.Fatalf("Sandbox.Destroy: %v", err)
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Errorf("fc.json still exists after Destroy")
	}
}

func TestParseVersionSkipsNonSemverPreamble(t *testing.T) {
	out := "Firecracker build info\nFirecracker v1.18.0\n"
	if got := ParseVersion(out); got != "1.18.0" {
		t.Fatalf("ParseVersion(%q) = %q, want %q", out, got, "1.18.0")
	}
	if got := ParseVersion("Firecracker build\n"); got != "" {
		t.Fatalf("ParseVersion(non-semver) = %q, want empty", got)
	}
}

func TestVMMJailSpecIsolatesPerSessionSocketDirs(t *testing.T) {
	rt := testhome.TempDir(t, "fcsock")
	t.Setenv("XDG_RUNTIME_DIR", rt)
	sharedParent := filepath.Join(paths.RuntimeDir(), "v")

	sA := paths.VMMSocket("sessA")
	sB := paths.VMMSocket("sessB")
	if filepath.Dir(sA) == filepath.Dir(sB) || filepath.Dir(sA) == sharedParent {
		t.Fatalf("expected disjoint private socket dirs, got %s and %s (shared=%s)", sA, sB, sharedParent)
	}
	js := VMMJailSpec(VMConfig{
		APISocket:   sA,
		VsockSocket: paths.VsockSocket("sessA"),
		KernelPath:  "/tmp/vmlinux",
		ConfigPath:  "/tmp/fc.json",
		Tools:       microvm.DiskVerity{Path: "/tmp/tools.erofs"},
	}, "/tmp/fc", []string{"--api-sock", sA})

	wantDir := paths.VMMSocketDir("sessA")
	foundOwn := false
	for _, b := range js.Binds {
		if b.Src == sharedParent {
			t.Fatalf("VMMJailSpec exposed shared socket parent %s in %+v", sharedParent, js.Binds)
		}
		if b.Src == paths.VMMSocketDir("sessB") {
			t.Fatalf("VMMJailSpec exposed sibling session socket dir %s", b.Src)
		}
		if b.Src == wantDir && b.Mode == jail.BindRW {
			foundOwn = true
		}
	}
	if !foundOwn {
		t.Fatalf("VMMJailSpec missing private BindRW on %s: %+v", wantDir, js.Binds)
	}
}

func TestBuildVerifiedJailSpecGatesLandlockRulesOnKernelABI(t *testing.T) {
	origABI := landlockABI
	t.Cleanup(func() { landlockABI = origABI })

	cfg := VMConfig{
		VMMPath:         "/proc/self/fd/3",
		KernelPath:      "/proc/self/fd/4",
		ConfigPath:      "/tmp/sess/fc.json",
		APISocket:       "/run/user/1000/v/s1/vmm",
		VsockSocket:     "/run/user/1000/v/s1/vsock",
		SessionDiskPath: "/tmp/sess/disk.img",
		RestoreDir:      "/tmp/sess/memory",
	}
	prep := &microvm.PreparedLaunch{UseJailRule: true}

	// Linux 5.10 has Landlock ABI 0; buildVerifiedJailSpec must not force
	// jail-exec Landlock rules that would abort Firecracker boots on 5.10.
	landlockABI = func() int { return 0 }
	js510 := buildVerifiedJailSpec(cfg, prep, []string{"--api-sock", cfg.APISocket}, SandboxOptions{})
	if len(js510.Rules) != 0 {
		t.Fatalf("ABI 0 buildVerifiedJailSpec Rules = %+v, want empty", js510.Rules)
	}

	// Linux >= 5.13 (ABI >= 1) keeps explicit Landlock rules layered inside bwrap.
	landlockABI = func() int { return 3 }
	js61 := buildVerifiedJailSpec(cfg, prep, []string{"--api-sock", cfg.APISocket}, SandboxOptions{})
	if len(js61.Rules) == 0 {
		t.Fatal("ABI 3 buildVerifiedJailSpec omitted Landlock rules, want populated")
	}
}

func TestOpenedSandboxSurfacesHTTPAndStatErrorsInStopAndWait(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket lifecycle test requires unix")
	}
	dir := testhome.TempDir(t, "fcerr")
	apiSock := filepath.Join(dir, "fc.vmm")
	ln, err := net.Listen("unix", apiSock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "internal fault", http.StatusInternalServerError)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	o := &OpenedSandbox{id: "fcerr1", client: NewClient(apiSock, TransportMMIO), apiSocket: apiSock}
	if err := o.Stop(context.Background(), 200*time.Millisecond); err == nil {
		t.Fatal("OpenedSandbox.Stop returned nil on HTTP 500 from live VMM")
	}
	if ex := o.Wait(); ex.Err == nil {
		t.Fatalf("OpenedSandbox.Wait on HTTP 500 = %+v, want non-nil Err", ex)
	}

	// Non-ENOENT stat error (ENOTDIR) must also return an error rather than not-running.
	badFile := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(badFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	oBad := &OpenedSandbox{id: "fcerr2", client: NewClient(filepath.Join(badFile, "vmm"), TransportMMIO), apiSocket: filepath.Join(badFile, "vmm")}
	if running, err := oBad.checkRunning(context.Background()); !running || err == nil {
		t.Fatalf("checkRunning(ENOTDIR) = (%v, %v), want (true, err)", running, err)
	}
	if ex := oBad.Wait(); ex.Err == nil {
		t.Fatalf("Wait(ENOTDIR) = %+v, want non-nil Err", ex)
	}
}

func TestDriverPreparePrefersHelperToolsOverLegacySidecar(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	tmp := t.TempDir()
	runDir := filepath.Join(tmp, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	rp := DefaultRuntimePaths()
	if err := os.MkdirAll(rp.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{rp.VMM, rp.Kernel} {
		if err := os.WriteFile(p, []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(rp.Tools, []byte("stale-tools"), 0o600); err != nil {
		t.Fatal(err)
	}
	sidecar, _ := json.Marshal(microvm.ToolsRecord{
		Path:       rp.Tools,
		RootHash:   strings.Repeat("e", 64),
		DataBlocks: 16,
		FSType:     "ext4",
	})
	if err := os.WriteFile(rp.Tools+".json", sidecar, 0o600); err != nil {
		t.Fatal(err)
	}

	helper := filepath.Join(tmp, "new-helper")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\necho new-helper\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	sb, err := (Driver{}).Prepare(context.Background(), wall.Spec{ID: "fc-stale", Helper: helper})
	if err != nil {
		t.Fatalf("Driver.Prepare: %v", err)
	}
	fcSB := sb.(*Sandbox)
	sha, err := microvm.FileSHA256(helper)
	if err != nil {
		t.Fatal(err)
	}
	wantTools := microvm.ToolsImagePath(paths.ToolsImagesDir(), sha)
	if fcSB.opts.Config.Tools.Path != wantTools {
		t.Fatalf("Driver.Prepare Tools.Path = %q, want helper-keyed %q (not legacy %q)", fcSB.opts.Config.Tools.Path, wantTools, rp.Tools)
	}
}

func TestBundleFromStoredLabelClassifiesKindBeforeNameAndRejectsTraversal(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))

	if err := os.MkdirAll(paths.ArtefactsSHA256Dir(), 0o700); err != nil {
		t.Fatal(err)
	}
	put := func(data []byte) (string, string) {
		sum := shaHex(data)
		p := paths.ArtefactFile(sum)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return sum, p
	}
	vmmSHA, vmmPath := put([]byte("real-firecracker-vmm"))
	kernSHA, kernPath := put([]byte("real-kernel"))
	toolsSHA, toolsPath := put([]byte("real-tools"))

	rec := api.StoredRuntimeLabel{
		Runtime: "2026.12.fc",
		Items: []api.RuntimeAsset{
			{Kind: "vmm", Name: "", Arch: runtime.GOARCH, SHA256: vmmSHA, Size: int64(len("real-firecracker-vmm"))},
			{Kind: "kernel", Name: "vmlinux", Arch: runtime.GOARCH, SHA256: kernSHA, Size: int64(len("real-kernel"))},
			{Kind: "tools", Name: "firecracker-tools.erofs", Arch: runtime.GOARCH, SHA256: toolsSHA, Size: int64(len("real-tools")), RootHash: strings.Repeat("a", 64), DataBlocks: 8},
		},
	}
	b, ok := bundleFromStoredLabel(rec, runtime.GOARCH)
	if !ok {
		t.Fatal("bundleFromStoredLabel rejected valid manifest with unnamed VMM and firecracker-tools.erofs")
	}
	if b.VMM != vmmPath || b.Kernel != kernPath || b.Tools.Path != toolsPath {
		t.Fatalf("bundleFromStoredLabel misclassified items: got VMM=%q Kernel=%q Tools=%q; want %q, %q, %q", b.VMM, b.Kernel, b.Tools.Path, vmmPath, kernPath, toolsPath)
	}

	// Path-traversal label must be rejected even if files exist outside artefacts/runtime/.
	escapeDir := filepath.Join(filepath.Dir(paths.ArtefactsRuntimeDir()), "escape")
	if err := os.MkdirAll(escapeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rp := RuntimePathsIn(escapeDir)
	for _, p := range []string{rp.VMM, rp.Kernel} {
		if err := os.WriteFile(p, []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ResolveRuntimeBundle("../escape"); err == nil {
		t.Fatal("ResolveRuntimeBundle accepted traversal label \"../escape\"")
	}
}

func TestInstallRuntimeBlocksOnLabelLock(t *testing.T) {
	root := t.TempDir()
	runtimeDir := filepath.Join(root, "runtime", RuntimeLabel)
	lockPath := filepath.Join(root, "runtime", "."+RuntimeLabel+".lock")
	unlock, err := wall.LockFile(context.Background(), lockPath, true)
	if err != nil {
		t.Fatalf("wall.LockFile: %v", err)
	}
	defer unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	_, err = InstallRuntime(ctx, InstallOptions{
		Dir:  runtimeDir,
		Arch: "amd64",
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("InstallRuntime while label lock held = %v, want context.DeadlineExceeded", err)
	}
}

func TestProbeVersionFloorReasonHasNoEmbeddedTryHint(t *testing.T) {
	tmp := t.TempDir()
	rp := RuntimePathsIn(tmp)
	for _, p := range []string{rp.VMM, rp.Kernel} {
		if err := os.WriteFile(p, []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	p := ProbeWith(context.Background(), ProbeDeps{
		GOOS:          "linux",
		GOARCH:        "amd64",
		KernelRelease: func() string { return "6.1.99" },
		Stat: func(path string) (os.FileInfo, error) {
			if path == microvm.DevKVMPath || path == "/usr/sbin/mkfs.ext4" {
				return os.Stat(rp.VMM)
			}
			return os.Stat(path)
		},
		CheckKVMRW:   func(string) error { return nil },
		LookPath:     func(string) (string, error) { return "/usr/sbin/mkfs.ext4", nil },
		RuntimePaths: func() RuntimePaths { return rp },
		VerifySHA256: func(string, string) error { return nil },
		RunCmd: func(context.Context, string, ...string) ([]byte, error) {
			return []byte("Firecracker v1.15.0\n"), nil
		},
	})
	if p.OK {
		t.Fatalf("ProbeWith below floor succeeded: %+v", p)
	}
	if strings.Contains(p.Reason, "Try:") {
		t.Fatalf("ProbeWith Reason contains embedded Try hint: %q", p.Reason)
	}
	if p.Fix == "" {
		t.Fatal("ProbeWith Fix is empty, want install command")
	}
}
