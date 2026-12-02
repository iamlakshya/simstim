package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

func startFakeVsockServer(t *testing.T, vmsDir string) func() {
	t.Helper()
	sockPath := filepath.Join(vmsDir, "vsock.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen fake vsock: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				br := bufio.NewReader(c)
				if _, err := br.ReadString('\n'); err != nil {
					_ = c.Close()
					return
				}
				_, _ = io.WriteString(c, "OK 1024\n")
				// Keep connection open until caller closes it.
				_, _ = io.Copy(io.Discard, br)
				_ = c.Close()
			}(conn)
		}
	}()
	return func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func TestSlotMicroVMSandboxForwardsBootSettingsAndDoesNotMutateManifest(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix vsock socket test")
	}
	home := testhome.TempDir(t, "slot-boot")
	t.Setenv("HOME", home)
	vmsDir := filepath.Join(home, "vms")
	if err := os.MkdirAll(vmsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stopVsock := startFakeVsockServer(t, vmsDir)
	defer stopVsock()

	mkFile := func(name string) string {
		p := filepath.Join(home, name)
		if err := os.WriteFile(p, []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	vmmPath := mkFile("vmm")
	kernelPath := mkFile("kernel")
	toolsPath := mkFile("tools.img")
	rootfsPath := mkFile("rootfs.img")
	agentsPath := mkFile("agents.img")

	var mu sync.Mutex
	var gotStart host.LauncherStartReq
	restore := host.SetSeparateAccountsForTest(true, func(_ context.Context, reqLine []byte, _ io.Reader) (host.LauncherResp, error) {
		var hdr struct {
			Op string `json:"op"`
		}
		if err := json.Unmarshal(reqLine, &hdr); err != nil {
			return host.LauncherResp{}, err
		}
		switch hdr.Op {
		case "store":
			return host.LauncherResp{OK: true}, nil
		case "start":
			var sr host.LauncherStartReq
			if err := json.Unmarshal(reqLine, &sr); err != nil {
				return host.LauncherResp{}, err
			}
			mu.Lock()
			gotStart = sr
			mu.Unlock()
			return host.LauncherResp{
				OK:     true,
				Slot:   "slot03",
				PID:    os.Getpid(),
				VMsDir: vmsDir,
			}, nil
		case "kill":
			return host.LauncherResp{OK: true}, nil
		default:
			return host.LauncherResp{}, errors.New("unexpected op " + hdr.Op)
		}
	})
	defer restore()

	manifest := &host.Manifest{
		ID:       "abcd2345",
		HostName: "devbox",
		Wall: &host.WallRecord{
			Driver:         chv.DriverName,
			OwnAccount:     true,
			System:         "keep",
			Sudo:           true,
			Docker:         true,
			GuestHome:      "/home/dev",
			WorkspaceGuest: "/src/app",
		},
	}
	sb := newSlotMicroVMSandbox(
		"abcd2345",
		chv.DriverName,
		manifest,
		vmmPath,
		kernelPath,
		nil,
		nil,
		microvm.DiskVerity{Path: toolsPath, RootHash: strings.Repeat("a", 64), DataBlocks: 10},
		&microvm.DiskVerity{Path: rootfsPath, RootHash: strings.Repeat("b", 64), DataBlocks: 20},
		agentsPath,
		2,
		1<<30,
		10<<30,
	)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := sb.Start(ctx)
	if err != nil {
		t.Fatalf("sb.Start: %v", err)
	}
	defer func() {
		_ = conn.Close()
		_ = sb.Kill()
	}()

	mu.Lock()
	sr := gotStart
	mu.Unlock()
	if !sr.KeepSystem || !sr.Sudo || !sr.Docker {
		t.Fatalf("LauncherStartReq booleans = (%v,%v,%v), want (true,true,true)", sr.KeepSystem, sr.Sudo, sr.Docker)
	}
	if sr.GuestHome != "/home/dev" || sr.WorkspaceGuest != "/src/app" {
		t.Fatalf("LauncherStartReq guest paths = (%q,%q), want (/home/dev,/src/app)", sr.GuestHome, sr.WorkspaceGuest)
	}
	if sb.Slot() != "slot03" {
		t.Fatalf("sb.Slot() = %q, want slot03", sb.Slot())
	}
	// Start must not mutate the caller's manifest directly (supervisor copies Slot under s.mu).
	if manifest.Wall.Slot != "" {
		t.Fatalf("manifest.Wall.Slot mutated directly to %q; want empty", manifest.Wall.Slot)
	}

	sup := &Supervisor{
		sb: sb,
		m:  manifest,
	}
	sup.recordSandboxSlot()
	if manifest.Wall.Slot != "slot03" || !manifest.Wall.OwnAccount || !sup.dirty {
		t.Fatalf("recordSandboxSlot() -> slot=%q own=%v dirty=%v, want slot03/true/true", manifest.Wall.Slot, manifest.Wall.OwnAccount, sup.dirty)
	}
}

func TestSlotMicroVMStopFailedKillKeepsDoneOpenWhilePIDAlive(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("slotPIDAlive uses unix signal 0")
	}

	var killFail sync.Mutex
	failKill := true
	restore := host.SetSeparateAccountsForTest(true, func(_ context.Context, reqLine []byte, _ io.Reader) (host.LauncherResp, error) {
		var hdr struct {
			Op string `json:"op"`
		}
		_ = json.Unmarshal(reqLine, &hdr)
		if hdr.Op == "kill" {
			killFail.Lock()
			shouldFail := failKill
			killFail.Unlock()
			if shouldFail {
				return host.LauncherResp{OK: false, Error: "launcher busy"}, nil
			}
			return host.LauncherResp{OK: true}, nil
		}
		return host.LauncherResp{OK: true}, nil
	})
	defer restore()

	sb := &slotMicroVMSandbox{
		id:        "abcd2345",
		started:   true,
		pid:       os.Getpid(), // guaranteed alive
		done:      make(chan struct{}),
		watchDone: make(chan struct{}),
	}
	go sb.watchExit(sb.pid, sb.watchDone)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := sb.Stop(ctx, time.Second); err == nil {
		t.Fatal("Stop succeeded when LauncherKill failed; want error")
	}
	select {
	case <-sb.done:
		t.Fatal("sb.done closed while LauncherKill failed and VMM PID is still alive")
	default:
	}
	select {
	case <-sb.watchDone:
		t.Fatal("watchExit exited while VMM PID is still alive")
	default:
	}

	// Once LauncherKill succeeds, Stop must close done and join watchExit before returning.
	killFail.Lock()
	failKill = false
	killFail.Unlock()
	if err := sb.Stop(ctx, time.Second); err != nil {
		t.Fatalf("second Stop failed: %v", err)
	}
	select {
	case <-sb.done:
	default:
		t.Fatal("sb.done still open after successful Stop")
	}
	select {
	case <-sb.watchDone:
	default:
		t.Fatal("watchExit still running after Stop returned")
	}
}

func TestSlotMicroVMStopFailedKillFinishesWhenPIDDead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("slotPIDAlive uses unix signal 0")
	}

	// Obtain a guaranteed-dead PID by starting and reaping a short-lived helper.
	cmd := exec.Command("/bin/true")
	if err := cmd.Run(); err != nil {
		t.Skipf("cannot run /bin/true: %v", err)
	}
	deadPID := cmd.Process.Pid
	if slotPIDAlive(deadPID) {
		t.Skip("PID was immediately reused by the OS")
	}

	restore := host.SetSeparateAccountsForTest(true, func(_ context.Context, _ []byte, _ io.Reader) (host.LauncherResp, error) {
		return host.LauncherResp{OK: false, Error: "session already gone"}, nil
	})
	defer restore()

	sb := &slotMicroVMSandbox{
		id:        "abcd2345",
		started:   true,
		pid:       deadPID,
		done:      make(chan struct{}),
		watchDone: make(chan struct{}),
	}
	go sb.watchExit(deadPID, sb.watchDone)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := sb.Stop(ctx, time.Second)
	if err == nil {
		t.Fatal("Stop succeeded when LauncherKill failed; want error")
	}
	select {
	case <-sb.done:
	default:
		t.Fatal("sb.done remained open even though VMM PID is dead")
	}
	select {
	case <-sb.watchDone:
	default:
		t.Fatal("watchExit still running after Stop returned for dead PID")
	}
	ex := sb.Wait()
	if ex.Err == nil && !errors.Is(err, ex.Err) {
		// watchExit may have observed deadPID first and closed done with Exit{},
		// which is also valid once the process is gone.
		t.Logf("exit observed by watchExit first: %+v", ex)
	}
}

func TestSlotMicroVMVerifiesVMMAndKernelSpecsAndRuntimePins(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("supply.OpenVerified is Linux-only")
	}
	home := testhome.TempDir(t, "slot-verify")
	t.Setenv("HOME", home)
	vmsDir := filepath.Join(home, "vms")
	if err := os.MkdirAll(vmsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stopVsock := startFakeVsockServer(t, vmsDir)
	defer stopVsock()

	writeFile := func(name string, body []byte) (string, string, int64) {
		p := filepath.Join(home, name)
		if err := os.WriteFile(p, body, 0o600); err != nil {
			t.Fatal(err)
		}
		sha, sz, err := host.FileSHA256(p)
		if err != nil {
			t.Fatal(err)
		}
		return p, sha, sz
	}
	vmmPath, vmmSHA, vmmSize := writeFile("cloud-hypervisor", []byte("good-vmm-binary"))
	kernPath, kernSHA, kernSize := writeFile("vmlinux", []byte("good-kernel-image"))
	toolsPath, _, _ := writeFile("tools.img", []byte("tools"))
	rootfsPath, _, _ := writeFile("rootfs.img", []byte("rootfs"))
	agentsPath, _, _ := writeFile("agents.img", []byte("agents"))

	var mu sync.Mutex
	var launcherCalls int
	var gotStart host.LauncherStartReq
	restore := host.SetSeparateAccountsForTest(true, func(_ context.Context, reqLine []byte, _ io.Reader) (host.LauncherResp, error) {
		mu.Lock()
		launcherCalls++
		mu.Unlock()
		var hdr struct {
			Op string `json:"op"`
		}
		if err := json.Unmarshal(reqLine, &hdr); err != nil {
			return host.LauncherResp{}, err
		}
		switch hdr.Op {
		case "store", "kill":
			return host.LauncherResp{OK: true}, nil
		case "start":
			var sr host.LauncherStartReq
			if err := json.Unmarshal(reqLine, &sr); err != nil {
				return host.LauncherResp{}, err
			}
			mu.Lock()
			gotStart = sr
			mu.Unlock()
			return host.LauncherResp{OK: true, Slot: "slot01", PID: os.Getpid(), VMsDir: vmsDir}, nil
		default:
			return host.LauncherResp{}, errors.New("unexpected op " + hdr.Op)
		}
	})
	defer restore()

	// 1. Bundle VMMVerify mismatch must fail with DigestMismatchError before any launcher call.
	badVMM := &supply.VerifiedSpec{Name: "VMM", SHA256: strings.Repeat("0", 64), Size: vmmSize}
	goodKern := &supply.VerifiedSpec{Name: "guest kernel", SHA256: kernSHA, Size: kernSize}
	sbBadVMM := newSlotMicroVMSandbox(
		"abcd1111", chv.DriverName, &host.Manifest{ID: "abcd1111", HostName: "devbox", Wall: &host.WallRecord{Driver: chv.DriverName}},
		vmmPath, kernPath, badVMM, goodKern,
		microvm.DiskVerity{Path: toolsPath}, &microvm.DiskVerity{Path: rootfsPath}, agentsPath,
		2, 1<<30, 10<<30,
	)
	if _, err := sbBadVMM.Start(context.Background()); err == nil || !supply.IsDigestMismatch(err) {
		t.Fatalf("tampered VMM Start err = %v, want DigestMismatchError", err)
	}
	if launcherCalls != 0 {
		t.Fatalf("launcherCalls = %d after VMM mismatch, want 0", launcherCalls)
	}

	// 2. Manifest RuntimeAssets pin overrides bundle specs and rejects a tampered kernel.
	manifestBadKern := &host.Manifest{
		ID:       "abcd2222",
		HostName: "devbox",
		Wall: &host.WallRecord{
			Driver: chv.DriverName,
			RuntimeAssets: []api.RuntimeAsset{
				{Kind: "vmm", Name: "cloud-hypervisor", Arch: runtime.GOARCH, SHA256: vmmSHA, Size: vmmSize},
				{Kind: "kernel", Name: "vmlinux", Arch: runtime.GOARCH, SHA256: strings.Repeat("f", 64), Size: kernSize},
			},
		},
	}
	sbBadKern := newSlotMicroVMSandbox(
		"abcd2222", chv.DriverName, manifestBadKern,
		vmmPath, kernPath, nil, nil,
		microvm.DiskVerity{Path: toolsPath}, &microvm.DiskVerity{Path: rootfsPath}, agentsPath,
		2, 1<<30, 10<<30,
	)
	if _, err := sbBadKern.Start(context.Background()); err == nil || !supply.IsDigestMismatch(err) {
		t.Fatalf("tampered kernel pin Start err = %v, want DigestMismatchError", err)
	}
	if launcherCalls != 0 {
		t.Fatalf("launcherCalls = %d after kernel pin mismatch, want 0", launcherCalls)
	}

	// 3. Matching manifest RuntimeAssets pins pass verification and forward pinned digests.
	manifestGood := &host.Manifest{
		ID:       "abcd3333",
		HostName: "devbox",
		Wall: &host.WallRecord{
			Driver: chv.DriverName,
			RuntimeAssets: []api.RuntimeAsset{
				{Kind: "vmm", Name: "cloud-hypervisor", Arch: runtime.GOARCH, SHA256: vmmSHA, Size: vmmSize},
				{Kind: "kernel", Name: "vmlinux", Arch: runtime.GOARCH, SHA256: kernSHA, Size: kernSize},
			},
		},
	}
	sbGood := newSlotMicroVMSandbox(
		"abcd3333", chv.DriverName, manifestGood,
		vmmPath, kernPath, badVMM, nil, // manifest pin overrides stale bundle spec
		microvm.DiskVerity{Path: toolsPath}, &microvm.DiskVerity{Path: rootfsPath}, agentsPath,
		2, 1<<30, 10<<30,
	)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := sbGood.Start(ctx)
	if err != nil {
		t.Fatalf("verified Start failed: %v", err)
	}
	defer func() {
		_ = conn.Close()
		_ = sbGood.Kill()
	}()
	mu.Lock()
	sr := gotStart
	mu.Unlock()
	if sr.VMM != vmmSHA || sr.Kernel != kernSHA {
		t.Fatalf("LauncherStartReq digests = (%s, %s), want (%s, %s)", sr.VMM, sr.Kernel, vmmSHA, kernSHA)
	}
}
