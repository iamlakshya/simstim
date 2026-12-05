package supervisor

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/redact"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/firecracker"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
	"github.com/iamlakshya/simstim/internal/wall/nitro"
	"github.com/iamlakshya/simstim/internal/wall/process"
)

func TestSupervisorRecordsMemClaims(t *testing.T) {
	raw, _ := json.Marshal(guest.Event{
		Type:         "mem",
		MemUsed:      128 << 20,
		MemTotal:     512 << 20,
		MemAvailable: 384 << 20,
		OOMKills:     -5, // negative untrusted value must clamp to 0
	})
	ev, err := ParseEvent(raw)
	if err != nil {
		t.Fatalf("ParseEvent(mem): %v", err)
	}
	if ev.OOMKills != 0 || ev.MemUsed != 128<<20 || ev.MemTotal != 512<<20 {
		t.Fatalf("sanitized mem event = %+v", ev)
	}

	s := &Supervisor{
		id: "sess1",
		m:  &host.Manifest{ID: "sess1"},
	}
	s.applyGuestEvent(ev)
	if s.m.Guest == nil || s.m.Guest.Mem == nil {
		t.Fatal("expected Manifest.Guest.Mem to be recorded")
	}
	if s.m.Guest.Mem.Used != 128<<20 || s.m.Guest.Mem.Total != 512<<20 || s.m.Guest.Mem.Available != 384<<20 {
		t.Fatalf("Guest.Mem = %+v", s.m.Guest.Mem)
	}
}

func TestSupervisorCHVUsesSyntheticDNSAndProxy(t *testing.T) {
	var gotArgs egress.StartArgs
	s := &Supervisor{
		id: "vm1",
		m: &host.Manifest{
			ID:    "vm1",
			Name:  "vm-session",
			Agent: host.AgentInfo{Kind: "claude"},
			Wall: &host.WallRecord{
				Level:  "microvm",
				Driver: "chv",
			},
		},
		opt: Options{
			EgressStarter: func(_ context.Context, _ string, args egress.StartArgs, _ egress.AuditSink) (*egress.Client, func(), error) {
				gotArgs = args
				return nil, func() {}, nil
			},
		},
	}
	if err := s.initEgress(); err != nil {
		t.Fatalf("initEgress: %v", err)
	}
	if gotArgs.DNSMode != egress.DNSModeSynthetic {
		t.Errorf("chv egress DNSMode = %q, want %q", gotArgs.DNSMode, egress.DNSModeSynthetic)
	}
	req, err := s.buildStartReq(nil, nil)
	if err != nil {
		t.Fatalf("buildStartReq: %v", err)
	}
	if req.ProxyURL != process.GuestProxyURL {
		t.Errorf("chv StartReq.ProxyURL = %q, want %q", req.ProxyURL, process.GuestProxyURL)
	}
}

func TestSupervisorFirecrackerUsesSyntheticDNSAndProxy(t *testing.T) {
	var gotArgs egress.StartArgs
	s := &Supervisor{
		id: "fc1",
		m: &host.Manifest{
			ID:    "fc1",
			Name:  "fc-session",
			Agent: host.AgentInfo{Kind: "claude"},
			Wall: &host.WallRecord{
				Level:  "microvm",
				Driver: "firecracker",
			},
		},
		opt: Options{
			EgressStarter: func(_ context.Context, _ string, args egress.StartArgs, _ egress.AuditSink) (*egress.Client, func(), error) {
				gotArgs = args
				return nil, func() {}, nil
			},
		},
	}
	if err := s.initEgress(); err != nil {
		t.Fatalf("initEgress: %v", err)
	}
	if gotArgs.DNSMode != egress.DNSModeSynthetic {
		t.Errorf("firecracker egress DNSMode = %q, want %q", gotArgs.DNSMode, egress.DNSModeSynthetic)
	}
	req, err := s.buildStartReq(nil, nil)
	if err != nil {
		t.Fatalf("buildStartReq: %v", err)
	}
	if req.ProxyURL != process.GuestProxyURL {
		t.Errorf("firecracker StartReq.ProxyURL = %q, want %q", req.ProxyURL, process.GuestProxyURL)
	}
}

func TestSupervisorNitroUsesSyntheticDNSAndProxy(t *testing.T) {
	var gotArgs egress.StartArgs
	s := &Supervisor{
		id: "nit1",
		m: &host.Manifest{
			ID:    "nit1",
			Name:  "nitro-session",
			Agent: host.AgentInfo{Kind: "claude"},
			Wall: &host.WallRecord{
				Level:  "microvm",
				Driver: nitro.DriverName,
			},
		},
		opt: Options{
			EgressStarter: func(_ context.Context, _ string, args egress.StartArgs, _ egress.AuditSink) (*egress.Client, func(), error) {
				gotArgs = args
				return nil, func() {}, nil
			},
		},
	}
	if err := s.initEgress(); err != nil {
		t.Fatalf("initEgress: %v", err)
	}
	if gotArgs.DNSMode != egress.DNSModeSynthetic {
		t.Errorf("nitro egress DNSMode = %q, want %q", gotArgs.DNSMode, egress.DNSModeSynthetic)
	}
	req, err := s.buildStartReq(nil, nil)
	if err != nil {
		t.Fatalf("buildStartReq: %v", err)
	}
	if req.ProxyURL != process.GuestProxyURL {
		t.Errorf("nitro StartReq.ProxyURL = %q, want %q", req.ProxyURL, process.GuestProxyURL)
	}
}

func TestNewMicroVMSandboxMatchesRunningHelperForCHVAndFirecracker(t *testing.T) {
	// Hide mkfs.erofs so tools image builds use pure-Go ext4 fallback everywhere.
	t.Setenv("PATH", t.TempDir())
	root := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(root, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	// Create a valid ext4 + dm-verity root image in the host image store.
	platHex := strings.Repeat("a", 64)
	imgDir := filepath.Join(paths.ImagesDir(), platHex)
	if err := os.MkdirAll(imgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	if err := tw.WriteHeader(&tar.Header{Name: "bin", Typeflag: tar.TypeDir, Mode: 0o755}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	rootfsPath := filepath.Join(imgDir, "rootfs.img")
	rf, err := os.OpenFile(rootfsPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	rootHash, _, err := image.ConvertTar(&tarBuf, rf)
	_ = rf.Close()
	if err != nil {
		t.Fatalf("ConvertTar: %v", err)
	}
	recBytes, _ := json.Marshal(api.ImageRecord{
		Ref:            "docker.io/library/test:latest",
		Digest:         "sha256:" + platHex,
		PlatformDigest: "sha256:" + platHex,
		Arch:           runtime.GOARCH,
		RootHash:       rootHash,
	})
	if err := os.WriteFile(filepath.Join(imgDir, "image.json"), recBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// Stage Cloud Hypervisor and Firecracker runtime stubs without any legacy tools.erofs.
	chvRP := chv.DefaultRuntimePaths()
	if err := os.MkdirAll(chvRP.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{chvRP.VMM, chvRP.CHRemote, chvRP.Kernel} {
		if err := os.WriteFile(p, []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fcRP := firecracker.DefaultRuntimePaths()
	if err := os.MkdirAll(fcRP.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{fcRP.VMM, fcRP.Kernel} {
		if err := os.WriteFile(p, []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	helperA := filepath.Join(root, "helper-a")
	helperB := filepath.Join(root, "helper-b")
	if err := os.WriteFile(helperA, []byte("#!/bin/sh\necho helper-A\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(helperB, []byte("#!/bin/sh\necho helper-B\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	shaA, _ := microvm.FileSHA256(helperA)
	shaB, _ := microvm.FileSHA256(helperB)
	wantA := microvm.ToolsImagePath(paths.ToolsImagesDir(), shaA)
	wantB := microvm.ToolsImagePath(paths.ToolsImagesDir(), shaB)

	makeManifest := func(id, driver string) *host.Manifest {
		return &host.Manifest{
			Schema: 1,
			ID:     id,
			Name:   "sess-" + id,
			Image: &host.ManifestImage{
				Ref:            "docker.io/library/test:latest",
				Digest:         "sha256:" + platHex,
				PlatformDigest: "sha256:" + platHex,
				RootHash:       rootHash,
			},
			Wall: &host.WallRecord{
				Level:  api.LevelMicroVM,
				Driver: driver,
			},
		}
	}

	// Cloud Hypervisor: helper A builds tools-<shaA>.erofs; helper B builds tools-<shaB>.erofs.
	if _, err := NewMicroVMSandbox("vmchv1", helperA, makeManifest("vmchv1", chv.DriverName)); err != nil {
		t.Fatalf("NewMicroVMSandbox(chv, A): %v", err)
	}
	if _, err := os.Stat(wantA); err != nil {
		t.Fatalf("expected tools image for helper A at %s: %v", wantA, err)
	}
	if _, err := NewMicroVMSandbox("vmchv1", helperB, makeManifest("vmchv1", chv.DriverName)); err != nil {
		t.Fatalf("NewMicroVMSandbox(chv, B): %v", err)
	}
	if _, err := os.Stat(wantB); err != nil {
		t.Fatalf("expected tools image for helper B at %s: %v", wantB, err)
	}

	// Firecracker: both helper A and helper B resolve their matching content-addressed tools images.
	if _, err := NewMicroVMSandbox("vmfc01", helperA, makeManifest("vmfc01", firecracker.DriverName)); err != nil {
		t.Fatalf("NewMicroVMSandbox(firecracker, A): %v", err)
	}
	if _, err := NewMicroVMSandbox("vmfc01", helperB, makeManifest("vmfc01", firecracker.DriverName)); err != nil {
		t.Fatalf("NewMicroVMSandbox(firecracker, B): %v", err)
	}
	nitroSB, err := NewMicroVMSandbox("vmnit1", helperA, makeManifest("vmnit1", nitro.DriverName))
	if err != nil {
		t.Fatalf("NewMicroVMSandbox(nitro, A): %v", err)
	}
	if _, err := nitroSB.Start(context.Background()); err == nil {
		t.Fatal("nitroSB.Start unexpectedly succeeded without EC2 hardware")
	} else {
		var uerr *nitro.UnavailableError
		if !errors.As(err, &uerr) || uerr.ErrorCode() != "wall_unavailable" || uerr.Hint == "" {
			t.Fatalf("nitroSB.Start err = %v, want wall_unavailable with Hint", err)
		}
	}

	// Missing helper fails with actionable error and records StateErrored on runMicroVM.
	badManifest := makeManifest("vmbad1", chv.DriverName)
	if err := badManifest.Save(); err != nil {
		t.Fatal(err)
	}
	err = runMicroVM("vmbad1", filepath.Join(root, "no-such-helper"), badManifest)
	if err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("runMicroVM(missing helper) = %v, want error with Try:", err)
	}
	reloaded, err := host.LoadManifest("vmbad1")
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Status.State != host.StateErrored || !strings.Contains(reloaded.Status.Reason, "Try:") {
		t.Fatalf("reloaded failed manifest status = %+v, want StateErrored with Try:", reloaded.Status)
	}
}

func TestApplyStartRequestRuntimePinsOverridesBundle(t *testing.T) {
	baseVMM := &supply.VerifiedSpec{
		Name:     "VMM",
		HostName: "box",
		SHA256:   strings.Repeat("a", 64),
		FSVerity: strings.Repeat("b", 64),
		Size:     100,
	}
	baseKern := &supply.VerifiedSpec{
		Name:     "guest kernel",
		HostName: "box",
		SHA256:   strings.Repeat("c", 64),
		FSVerity: strings.Repeat("d", 64),
		Size:     200,
	}

	wantVMMSHA := strings.Repeat("1", 64)
	wantVMMFSV := strings.Repeat("2", 64)
	wantKernSHA := strings.Repeat("3", 64)
	wantKernFSV := strings.Repeat("4", 64)

	assets := []api.RuntimeAsset{
		{Kind: "vmm", Name: "ch-remote", Arch: "amd64", SHA256: strings.Repeat("9", 64), Size: 50},
		{Kind: "vmm", Name: "cloud-hypervisor", Arch: "arm64", SHA256: strings.Repeat("8", 64), Size: 55},
		{Kind: "vmm", Name: "cloud-hypervisor", Arch: "amd64", SHA256: wantVMMSHA, FSVerity: wantVMMFSV, Size: 7709448},
		{Kind: "kernel", Name: "guest", Arch: "amd64", SHA256: wantKernSHA, FSVerity: wantKernFSV, Size: 40868128},
		{Kind: "tools", Name: "tools", Arch: "amd64", SHA256: strings.Repeat("7", 64), Size: 999},
	}

	gotVMM, gotKern := applyStartRequestRuntimePins(chv.DriverName, assets, "amd64", "box", baseVMM, baseKern)
	if gotVMM == nil || gotVMM.SHA256 != wantVMMSHA || gotVMM.FSVerity != wantVMMFSV || gotVMM.Size != 7709448 || gotVMM.HostName != "box" {
		t.Fatalf("gotVMM = %+v, want client override", gotVMM)
	}
	if gotKern == nil || gotKern.SHA256 != wantKernSHA || gotKern.FSVerity != wantKernFSV || gotKern.Size != 40868128 || gotKern.HostName != "box" {
		t.Fatalf("gotKern = %+v, want client override", gotKern)
	}

	// Firecracker driver matches firecracker VMM assets (not cloud-hypervisor).
	wantFCVMM := strings.Repeat("5", 64)
	fcAssets := append(append([]api.RuntimeAsset(nil), assets...), api.RuntimeAsset{
		Kind:   "vmm",
		Name:   "firecracker",
		Arch:   "amd64",
		SHA256: wantFCVMM,
		Size:   3145728,
	})
	gotFCVMM, gotFCKern := applyStartRequestRuntimePins(firecracker.DriverName, fcAssets, "amd64", "fcbox", baseVMM, baseKern)
	if gotFCVMM == nil || gotFCVMM.SHA256 != wantFCVMM || gotFCVMM.Size != 3145728 || gotFCVMM.HostName != "fcbox" {
		t.Fatalf("gotFCVMM = %+v, want firecracker override", gotFCVMM)
	}
	if gotFCKern == nil || gotFCKern.SHA256 != wantKernSHA || gotFCKern.HostName != "fcbox" {
		t.Fatalf("gotFCKern = %+v, want kernel override", gotFCKern)
	}
}

type bootFailSandbox struct {
	stderr string
	exit   Exit
	exited bool
}

func (*bootFailSandbox) Start(context.Context) (net.Conn, error) {
	return nil, errors.New("not called")
}
func (*bootFailSandbox) Stop(context.Context, time.Duration) error { return nil }
func (*bootFailSandbox) Kill() error                               { return nil }
func (b *bootFailSandbox) Wait() Exit                              { return b.exit }
func (*bootFailSandbox) Destroy() error                            { return nil }
func (b *bootFailSandbox) Stderr() string                          { return b.stderr }
func (b *bootFailSandbox) ExitStatus() (Exit, bool)                { return b.exit, b.exited }

func TestFinishBootFailureLogsVMMStderrAndExitStatus(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(root, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	id := "vmfail01"
	m := &host.Manifest{
		Schema: 1,
		ID:     id,
		Name:   "vm-fail",
		Agent:  host.AgentInfo{Kind: "shell", Argv: []string{"true"}},
		Wall:   &host.WallRecord{Level: "microvm", Driver: chv.DriverName},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	lf, err := host.OpenRotatingLog(paths.SupervisorLog(id))
	if err != nil {
		t.Fatal(err)
	}
	const rawSecret = "super-secret-boot-token-8888"
	sb := &bootFailSandbox{
		stderr: "Error: jail-exec: exec /proc/self/fd/3: permission denied\nsecret=" + rawSecret + "\n",
		exit:   Exit{Code: 1},
		exited: true,
	}
	s := &Supervisor{
		id:          id,
		m:           m,
		sb:          sb,
		log:         host.NewSessionLogger(lf),
		secretRules: redact.BuildRules([]string{rawSecret}, redact.Placeholder),
	}
	bootErr := errors.New("sandbox_boot: the VMM exited or failed to boot (exit code 1: " + rawSecret + "): the VMM exited before guest init answered. Try: run host doctor or check supervisor.log")
	_ = s.finishBootFailure(bootErr)
	_ = lf.Close()

	rawLog, err := os.ReadFile(paths.SupervisorLog(id))
	if err != nil {
		t.Fatalf("read supervisor.log: %v", err)
	}
	logText := string(rawLog)
	if strings.Contains(logText, rawSecret) {
		t.Fatalf("supervisor.log leaked secret:\n%s", logText)
	}
	for _, want := range []string{
		`msg="sandbox start failed"`,
		"vmm_exit_code=1",
		"vmm_stderr=",
		"jail-exec: exec /proc/self/fd/3: permission denied",
		"supervisor.log",
	} {
		if !strings.Contains(logText, want) {
			t.Fatalf("supervisor.log missing %q:\n%s", want, logText)
		}
	}
	reloaded, err := host.LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(reloaded.Status.Reason, rawSecret) {
		t.Fatalf("manifest reason leaked secret: %q", reloaded.Status.Reason)
	}
	if !strings.Contains(reloaded.Status.Reason, "exit code 1") || !strings.Contains(reloaded.Status.Reason, "supervisor.log") {
		t.Fatalf("manifest reason = %q, want exit code 1 and supervisor.log hint", reloaded.Status.Reason)
	}
}
