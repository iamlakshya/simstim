//go:build linux

package host

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/supply/launch"
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

const (
	e2eSlotSessionID1 = "e2es2345"
	e2eSlotSessionID2 = "e2es4567"
)

const slotProbeTemplate = `package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
)

type probeReport struct {
	UID           int    ` + "`json:\"uid\"`" + `
	EUID          int    ` + "`json:\"euid\"`" + `
	StoreWriteErr string ` + "`json:\"store_write_err\"`" + `
	HomeReadErr   string ` + "`json:\"home_read_err\"`" + `
}

func parseVsockSocket(spec string) string {
	for _, part := range strings.Split(spec, ",") {
		if v, ok := strings.CutPrefix(part, "socket="); ok {
			return v
		}
	}
	return ""
}

func main() {
	var apiSock, vsockSock string
	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--api-socket" && i+1 < len(args):
			apiSock = strings.TrimPrefix(args[i+1], "path=")
			i++
		case strings.HasPrefix(args[i], "--api-socket="):
			apiSock = strings.TrimPrefix(strings.TrimPrefix(args[i], "--api-socket="), "path=")
		case args[i] == "--vsock" && i+1 < len(args):
			vsockSock = parseVsockSocket(args[i+1])
			i++
		case strings.HasPrefix(args[i], "--vsock="):
			vsockSock = parseVsockSocket(strings.TrimPrefix(args[i], "--vsock="))
		}
	}

	rep := probeReport{UID: os.Getuid(), EUID: os.Geteuid()}
	if f, err := os.Create(filepath.Join(%q, "slot-probe-write")); err == nil {
		_ = f.Close()
		_ = os.Remove(filepath.Join(%q, "slot-probe-write"))
	} else {
		rep.StoreWriteErr = err.Error()
	}
	if _, err := os.ReadDir(%q); err != nil {
		rep.HomeReadErr = err.Error()
	} else {
		rep.HomeReadErr = "readable"
	}
	payload, _ := json.Marshal(rep)
	payload = append(payload, '\n')

	serve := func(sock string) {
		if sock == "" {
			return
		}
		_ = os.Remove(sock)
		ln, err := net.Listen("unix", sock)
		if err != nil {
			fmt.Fprintf(os.Stderr, "slot probe listen %%s: %%v\n", sock, err)
			return
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_, _ = c.Write(payload)
				_ = c.Close()
			}
		}()
	}
	serve(apiSock)
	serve(vsockSock)

	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
	<-ch
}
`

func buildSlotProbeBinary(t *testing.T, ctx context.Context, tmpDir, storeDir, homeDir string) string {
	t.Helper()
	probeSrc := filepath.Join(tmpDir, "probe.go")
	probeBin := filepath.Join(tmpDir, "probe-vmm")
	rendered := fmt.Sprintf(slotProbeTemplate, storeDir, storeDir, homeDir)
	if err := os.WriteFile(probeSrc, []byte(rendered), 0o600); err != nil {
		t.Fatal(err)
	}
	buildCmd := exec.CommandContext(ctx, "go", "build", "-o", probeBin, probeSrc)
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, berr := buildCmd.CombinedOutput(); berr != nil {
		t.Fatalf("build slot E2E probe ELF: %v\n%s", berr, string(out))
	}
	return probeBin
}

// TestSeparateAccountsRootE2EProbeBinary verifies without root that the E2E
// session IDs satisfy api.ValidSessionID and that the static probe ELF parses
// real chv.BuildArgv arguments (--api-socket path=... and --vsock socket=...)
// to serve JSON reports on both vmm.sock and vsock.sock.
func TestSeparateAccountsRootE2EProbeBinary(t *testing.T) {
	for _, id := range []string{e2eSlotSessionID1, e2eSlotSessionID2} {
		if !api.ValidSessionID(id) {
			t.Fatalf("E2E session ID %q is not a valid base32 session ID", id)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	tmp := t.TempDir()
	storeDir := filepath.Join(tmp, "store")
	homeDir := filepath.Join(tmp, "home")
	vmDir := filepath.Join(tmp, "vm")
	for _, d := range []string{storeDir, homeDir, vmDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(storeDir, 0o555); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(homeDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(storeDir, 0o700)
		_ = os.Chmod(homeDir, 0o700)
	})

	probeBin := buildSlotProbeBinary(t, ctx, tmp, storeDir, homeDir)
	dummyHash := strings.Repeat("a", 64)
	apiSock := filepath.Join(vmDir, "vmm.sock")
	vsockSock := filepath.Join(vmDir, "vsock.sock")
	argv, err := chv.BuildArgv(chv.VMConfig{
		VMMPath:     probeBin,
		APISocket:   apiSock,
		VsockSocket: vsockSock,
		KernelPath:  filepath.Join(tmp, "vmlinux"),
		CPUs:        1,
		MemoryBytes: 256 << 20,
		Tools: microvm.DiskVerity{
			Path:       filepath.Join(tmp, "tools.erofs"),
			RootHash:   dummyHash,
			DataBlocks: 1,
		},
		Image: &microvm.DiskVerity{
			Path:          filepath.Join(tmp, "rootfs.img"),
			RootHash:      dummyHash,
			DataBlocks:    1,
			HasSuperblock: true,
		},
		AgentsDiskPath:  filepath.Join(tmp, "agents.erofs"),
		SessionDiskPath: filepath.Join(vmDir, "session.disk"),
		SessionDirect:   true,
		InitArgs:        []string{"wall-init"},
	})
	if err != nil {
		t.Fatalf("chv.BuildArgv: %v", err)
	}

	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, probeBin, argv...)
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start probe binary: %v", err)
	}
	waitDone := make(chan error, 1)
	go func() { waitDone <- cmd.Wait() }()
	stopProbe := func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
		}
		select {
		case <-waitDone:
		case <-time.After(5 * time.Second):
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			<-waitDone
		}
	}
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			stopProbe()
		}
	})

	for _, sockPath := range []string{apiSock, vsockSock} {
		rep := dialSlotProbeSocket(t, sockPath)
		if rep.UID != os.Getuid() || rep.EUID != os.Geteuid() {
			t.Errorf("%s probe uid=%d euid=%d, want %d/%d", sockPath, rep.UID, rep.EUID, os.Getuid(), os.Geteuid())
		}
		if os.Geteuid() != 0 {
			if rep.StoreWriteErr == "" {
				t.Errorf("%s probe unexpectedly wrote to read-only storeDir", sockPath)
			}
			if rep.HomeReadErr == "readable" {
				t.Errorf("%s probe unexpectedly read inaccessible homeDir", sockPath)
			}
		}
	}
	stopped = true
	stopProbe()
	if stderr.Len() > 0 {
		t.Fatalf("unexpected probe stderr: %q", stderr.String())
	}
}

// TestSeparateAccountsRootE2E exercises the live root-installed slot launcher
// and 16 slot accounts on a Linux host that has run `host prepare --separate-accounts`.
// Strictly gated on E2E_ROOT=run so ordinary test runs never invoke sudo or
// require root-prepared host state (isolation spec 21.9).
func TestSeparateAccountsRootE2E(t *testing.T) {
	if os.Getenv("E2E_ROOT") != "run" {
		t.Skip("set E2E_ROOT=run on a Linux host prepared with --separate-accounts to run live root launcher checks")
	}
	if !SeparateAccountsActive() {
		t.Fatalf("SeparateAccountsActive() = false; run host prepare --separate-accounts first")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	// 1. Launcher responds with 16 slots and root-owned store is read-only to non-root.
	slots, err := LauncherSlots(ctx)
	if err != nil {
		t.Fatalf("LauncherSlots: %v", err)
	}
	if len(slots) != launch.SlotCount {
		t.Fatalf("len(slots) = %d, want %d", len(slots), launch.SlotCount)
	}
	if f, err := os.Create(filepath.Join(launch.SlotStoreSHA256Dir(), "probe-unpriv")); err == nil {
		_ = f.Close()
		_ = os.Remove(filepath.Join(launch.SlotStoreSHA256Dir(), "probe-unpriv"))
		t.Fatalf("non-root caller was able to write into %s", launch.SlotStoreSHA256Dir())
	}

	// 2. Build a tiny static ELF VMM probe and store it plus 4 dummy blobs.
	loginHome, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("UserHomeDir: %v", err)
	}
	tmp := t.TempDir()
	probeBin := buildSlotProbeBinary(t, ctx, tmp, launch.SlotStoreSHA256Dir(), loginHome)

	storeBlob := func(path string) string {
		t.Helper()
		sha, _, serr := FileSHA256(path)
		if serr != nil {
			t.Fatal(serr)
		}
		if err := LauncherStore(ctx, path, sha); err != nil {
			t.Fatalf("LauncherStore(%s): %v", filepath.Base(path), err)
		}
		return sha
	}

	vmmSHA := storeBlob(probeBin)
	if fi, serr := os.Stat(filepath.Join(launch.SlotStoreSHA256Dir(), vmmSHA)); serr != nil || fi.Mode().Perm() != 0o555 {
		t.Fatalf("stored ELF mode = (%v, %v), want 0555", fi, serr)
	}

	makeDummy := func(name, content string) string {
		p := filepath.Join(tmp, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return storeBlob(p)
	}
	kernelSHA := makeDummy("vmlinux", "slot-e2e-kernel")
	toolsSHA := makeDummy("tools.erofs", "slot-e2e-tools")
	imageSHA := makeDummy("rootfs.img", "slot-e2e-image")
	agentsSHA := makeDummy("agents.erofs", "slot-e2e-agents")

	startOne := func(sessID string) LauncherResp {
		t.Helper()
		t.Cleanup(func() {
			cctx, ccancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
			defer ccancel()
			_ = LauncherDestroy(cctx, sessID)
		})
		resp, serr := LauncherStart(ctx, LauncherStartReq{
			Session:         sessID,
			Driver:          "chv",
			VMM:             vmmSHA,
			Kernel:          kernelSHA,
			Tools:           toolsSHA,
			Image:           imageSHA,
			Agents:          agentsSHA,
			ToolsRootHash:   toolsSHA,
			ToolsDataBlocks: 1,
			ImageRootHash:   imageSHA,
			ImageDataBlocks: 1,
			CPUs:            1,
			MemoryMiB:       256,
			DiskMaxGiB:      1,
		}, "e2e-host")
		if serr != nil {
			t.Fatalf("LauncherStart(%s): %v", sessID, serr)
		}
		return resp
	}

	// 3. Start two sandboxes and verify distinct slots, slot UIDs, 02770 group
	// socket access, store/home isolation, and child cgroup placement (spec 21.9).
	r1 := startOne(e2eSlotSessionID1)
	r2 := startOne(e2eSlotSessionID2)
	if r1.Slot == "" || r2.Slot == "" || r1.Slot == r2.Slot {
		t.Fatalf("expected two distinct slots, got %q and %q", r1.Slot, r2.Slot)
	}

	callerUID := os.Getuid()
	slotUIDs := map[string]int{}
	for _, r := range []LauncherResp{r1, r2} {
		u, uerr := user.Lookup(r.Slot)
		if uerr != nil {
			t.Fatalf("user.Lookup(%s): %v", r.Slot, uerr)
		}
		suid, err := strconv.Atoi(u.Uid)
		if err != nil || suid <= 0 || suid == callerUID {
			t.Fatalf("invalid slot uid %q for %s (caller=%d)", u.Uid, r.Slot, callerUID)
		}
		slotUIDs[r.Slot] = suid

		if !procHasUID(r.PID, suid) {
			t.Fatalf("pid %d for %s is not running as slot uid %d", r.PID, r.Slot, suid)
		}

		// Verify vms/<id>/ retains 02770 and session.disk exists (0660).
		if dfi, derr := os.Lstat(r.VMsDir); derr != nil || (dfi.Mode()&(os.ModeSetgid|0o777)) != (os.ModeSetgid|0o770) {
			t.Fatalf("vms dir %s mode = (%v, %v), want 02770", r.VMsDir, dfi, derr)
		}
		if sfi, serr := os.Lstat(filepath.Join(r.VMsDir, "session.disk")); serr != nil || !sfi.Mode().IsRegular() || sfi.Mode().Perm() != 0o660 {
			t.Fatalf("session.disk in %s = (%v, %v), want regular 0660", r.VMsDir, sfi, serr)
		}

		// Verify VMM runs inside the allocated sub-cgroup beneath the caller's cgroup.
		cgRaw, cgErr := os.ReadFile(filepath.Join("/proc", strconv.Itoa(r.PID), "cgroup"))
		if cgErr != nil {
			t.Fatalf("read /proc/%d/cgroup: %v", r.PID, cgErr)
		}
		if r.Cgroup == "" || !strings.Contains(string(cgRaw), strings.TrimPrefix(r.Cgroup, "/sys/fs/cgroup")) {
			t.Fatalf("/proc/%d/cgroup = %q, want sub-cgroup %q", r.PID, strings.TrimSpace(string(cgRaw)), r.Cgroup)
		}

		// Verify unprivileged supervisor (callerGID) can connect to both sockets
		// and confirm slot account cannot write to store or read /home.
		for _, sockName := range []string{"vmm.sock", "vsock.sock"} {
			rep := dialSlotProbeSocket(t, filepath.Join(r.VMsDir, sockName))
			if rep.UID != suid || rep.EUID != suid {
				t.Errorf("%s/%s probe uid=%d euid=%d, want %d", r.Slot, sockName, rep.UID, rep.EUID, suid)
			}
			if rep.StoreWriteErr == "" {
				t.Errorf("%s/%s slot account was able to write into store", r.Slot, sockName)
			}
			if rep.HomeReadErr == "readable" {
				t.Errorf("%s/%s slot account could read /home", r.Slot, sockName)
			}
		}
	}

	// 4. Kill both sandboxes and verify zero processes of either slot UID remain.
	for _, sessID := range []string{e2eSlotSessionID1, e2eSlotSessionID2} {
		if err := LauncherKill(ctx, sessID); err != nil {
			t.Fatalf("LauncherKill(%s): %v", sessID, err)
		}
	}
	for slotName, suid := range slotUIDs {
		if anyProcWithUID(suid) {
			t.Fatalf("slot %s (uid %d) still has running processes after kill", slotName, suid)
		}
	}
	if _, err := LauncherPrune(ctx, []string{vmmSHA, kernelSHA, toolsSHA, imageSHA, agentsSHA}); err != nil {
		t.Fatalf("LauncherPrune: %v", err)
	}
}

type e2eProbeReport struct {
	UID           int    `json:"uid"`
	EUID          int    `json:"euid"`
	StoreWriteErr string `json:"store_write_err"`
	HomeReadErr   string `json:"home_read_err"`
}

func dialSlotProbeSocket(t *testing.T, sockPath string) e2eProbeReport {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var conn net.Conn
	var lastErr error
	for time.Now().Before(deadline) {
		conn, lastErr = net.DialTimeout("unix", sockPath, time.Second)
		if lastErr == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if conn == nil {
		t.Fatalf("dial slot socket %s via group permissions: %v", sockPath, lastErr)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var rep e2eProbeReport
	if err := json.NewDecoder(conn).Decode(&rep); err != nil {
		t.Fatalf("decode probe report from %s: %v", sockPath, err)
	}
	return rep
}

func procHasUID(pid, wantUID int) bool {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "status"))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if after, ok := strings.CutPrefix(line, "Uid:"); ok {
			for _, f := range strings.Fields(after) {
				if v, err := strconv.Atoi(f); err == nil && v == wantUID {
					return true
				}
			}
			return false
		}
	}
	return false
}

func anyProcWithUID(wantUID int) bool {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		if procHasUID(pid, wantUID) {
			return true
		}
	}
	return false
}
