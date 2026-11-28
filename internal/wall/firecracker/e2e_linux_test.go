//go:build linux

package firecracker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall/chv"
)

// TestFirecrackerLiveBootIsolationAndFidelity boots a real Firecracker v1.18.0
// microvm inside internal/jail (no jailer, MMIO transport, no --enable-pci) on
// a host with /dev/kvm, verifies /sys/bus/pci/devices is empty, runs
// escape.py --microvm (when FIRECRACKER_ESCAPE_PY is set) plus byte-exact
// truecolour/UTF-8 and PTY resize fidelity checks over virtio-vsock +
// internal/link, checks /work persistence and /home/agent reset across stop
// and cold wake, and verifies clean exit 0 on both ctl stop and SendCtrlAltDel.
//
// Opt-in via FIRECRACKER_E2E=1 with FIRECRACKER_BIN, FIRECRACKER_KERNEL,
// FIRECRACKER_TOOLS, FIRECRACKER_IMAGE (and optional FIRECRACKER_ESCAPE_PY).
func TestFirecrackerLiveBootIsolationAndFidelity(t *testing.T) {
	if os.Getenv("FIRECRACKER_E2E") != "1" {
		t.Skip("set FIRECRACKER_E2E=1 on a KVM host to run live Firecracker microvm tests")
	}
	fcBin := os.Getenv("FIRECRACKER_BIN")
	kernelPath := os.Getenv("FIRECRACKER_KERNEL")
	toolsPath := os.Getenv("FIRECRACKER_TOOLS")
	imgPath := os.Getenv("FIRECRACKER_IMAGE")
	if fcBin == "" || kernelPath == "" || toolsPath == "" || imgPath == "" {
		t.Fatal("FIRECRACKER_BIN, FIRECRACKER_KERNEL, FIRECRACKER_TOOLS and FIRECRACKER_IMAGE must be set")
	}

	tools, ok := readToolsSidecar(toolsPath)
	if !ok {
		t.Fatalf("read tools sidecar for %s failed", toolsPath)
	}
	f, err := os.Open(filepath.Clean(imgPath))
	if err != nil {
		t.Fatal(err)
	}
	rootHash, dataBlocks, _, err := image.InspectExt4Verity(f)
	_ = f.Close()
	if err != nil {
		t.Fatalf("InspectExt4Verity(%s): %v", imgPath, err)
	}
	rootfs := &chv.DiskVerity{
		Path:          imgPath,
		RootHash:      rootHash,
		DataBlocks:    dataBlocks,
		HasSuperblock: true,
	}

	tmp, err := os.MkdirTemp("/tmp", "fc-e2e-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmp) })
	diskPath := filepath.Join(tmp, "disk.img")
	bwrapPath, _ := exec.LookPath("bwrap")

	cfg := VMConfig{
		VMMPath:         fcBin,
		ConfigPath:      filepath.Join(tmp, "fc.json"),
		APISocket:       filepath.Join(tmp, "fc.sock"),
		VsockSocket:     filepath.Join(tmp, "v.sock"),
		KernelPath:      kernelPath,
		CPUs:            2,
		MemoryBytes:     512 << 20,
		Tools:           tools,
		Image:           rootfs,
		SessionDiskPath: diskPath,
		Transport:       TransportMMIO,
	}
	argv, err := BuildArgv(cfg)
	if err != nil {
		t.Fatalf("BuildArgv: %v", err)
	}
	if slices.Contains(argv, "--enable-pci") {
		t.Fatalf("Firecracker argv must not contain --enable-pci: %v", argv)
	}

	type liveVM struct {
		sb   *Sandbox
		ls   *link.Session
		ctl  *link.Stream
		ctlR *bufio.Reader
		ctlW *proto.Writer
	}

	bootOnce := func(sessID string) liveVM {
		sb := NewSandbox(SandboxOptions{
			Config:           cfg,
			SessionDiskBytes: 64 << 20,
			BwrapPath:        bwrapPath,
			BootTimeout:      30 * time.Second,
		})
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		conn, err := sb.Start(ctx)
		if err != nil {
			t.Fatalf("Firecracker Start(%s): %v\nstderr:\n%s", sessID, err, sb.Stderr())
		}
		ls := link.New(conn, link.Supervisor, link.Options{})
		ctl, err := ls.Open(ctx, link.KindCtl, nil)
		if err != nil {
			_ = ls.Close()
			_ = sb.Kill()
			t.Fatalf("open ctl: %v", err)
		}
		ctlR := bufio.NewReaderSize(ctl, 64<<10)
		ctlW := proto.NewWriter(ctl)
		startReq := map[string]any{
			"session": sessID,
			"name":    sessID,
			"agent":   "shell",
			"argv":    []string{"/bin/sh"},
			"env":     []string{"HOME=/home/agent", "PATH=/usr/local/bin:/usr/bin:/bin", "TERM=xterm-ghostty", "COLORTERM=truecolor"},
			"cwd":     "/work",
			"term":    "xterm-ghostty",
			"cols":    90,
			"rows":    28,
		}
		rawArgs, _ := json.Marshal(startReq)
		if err := ctlW.WriteJSONCtx(ctx, proto.TRequest, proto.Request{ID: 1, Op: "start", Args: rawArgs}); err != nil {
			t.Fatalf("write start req: %v", err)
		}
		for {
			fr, err := proto.Read(ctlR)
			if err != nil {
				t.Fatalf("read start response: %v", err)
			}
			if fr.Type != proto.TResponse {
				continue
			}
			var resp proto.Response
			if err := json.Unmarshal(fr.Payload, &resp); err != nil {
				t.Fatalf("decode start response: %v", err)
			}
			if !resp.OK {
				t.Fatalf("guest start failed: %+v", resp.Error)
			}
			break
		}
		return liveVM{sb: sb, ls: ls, ctl: ctl, ctlR: ctlR, ctlW: ctlW}
	}

	runExec := func(vm liveVM, reqID uint64, execID string, cmdArgv, env []string, stdinData []byte) (stdout, stderr string, code int) {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		args, _ := json.Marshal(map[string]any{
			"id":   execID,
			"argv": cmdArgv,
			"env":  env,
			"cwd":  "/work",
		})
		if err := vm.ctlW.WriteJSONCtx(ctx, proto.TRequest, proto.Request{ID: reqID, Op: "exec", Args: args}); err != nil {
			t.Fatalf("write exec req: %v", err)
		}
		for {
			fr, err := proto.Read(vm.ctlR)
			if err != nil {
				t.Fatalf("read exec ctl resp: %v", err)
			}
			if fr.Type != proto.TResponse {
				continue
			}
			var resp proto.Response
			if err := json.Unmarshal(fr.Payload, &resp); err != nil || resp.ID != reqID {
				continue
			}
			if !resp.OK {
				t.Fatalf("exec ctl failed: %+v", resp.Error)
			}
			break
		}
		st, err := vm.ls.Open(ctx, link.KindExec, map[string]string{"id": execID})
		if err != nil {
			t.Fatalf("open exec stream: %v", err)
		}
		defer st.Close()
		if len(stdinData) > 0 {
			if _, err := st.Write(stdinData); err != nil {
				t.Fatalf("write exec stdin: %v", err)
			}
		}
		_ = st.CloseWrite()
		var outBuf, errBuf bytes.Buffer
		exitCode, err := api.ReadExecStream(st, &outBuf, &errBuf)
		if err != nil {
			t.Fatalf("ReadExecStream(%s): %v (out=%q err=%q)", execID, err, outBuf.String(), errBuf.String())
		}
		return outBuf.String(), errBuf.String(), exitCode
	}

	// Boot 1: verify GET /, empty /sys/bus/pci/devices, byte-exact ANSI/UTF-8,
	// live PTY holder resize & echo, persistence marker, and escape.py --microvm.
	vm1 := bootOnce("fce2e1")
	info, err := NewClient(cfg.APISocket, TransportMMIO).GetInstanceInfo(context.Background())
	if err != nil || info.State != "Running" {
		t.Fatalf("GetInstanceInfo = (%+v, %v)", info, err)
	}
	out, errOut, code := runExec(vm1, 2, "pci", []string{
		"/bin/sh", "-c",
		"ls -A /sys/bus/pci/devices 2>/dev/null; echo PCI_END; " +
			"printf '\\033[38;2;12;34;56mFID_UTF8_é_FC\\033[0m\\n'; " +
			"echo FC_KEEP_MARKER > /work/keep.txt && echo EPHEM > /home/agent/.bashrc",
	}, nil, nil)
	if code != 0 {
		t.Fatalf("pci/fidelity exec failed (code=%d): out=%q err=%q", code, out, errOut)
	}
	pciBefore, _, _ := strings.Cut(out, "PCI_END")
	if strings.TrimSpace(pciBefore) != "" {
		t.Fatalf("/sys/bus/pci/devices is NOT empty inside Firecracker guest: %q", pciBefore)
	}
	if !strings.Contains(out, "\x1b[38;2;12;34;56mFID_UTF8_é_FC\x1b[0m") {
		t.Fatalf("byte-exact truecolour/UTF-8 fidelity mismatch: %q", out)
	}

	// Verify PTY fidelity directly over the holder stream (live output + resize).
	hCtx, hCancel := context.WithTimeout(context.Background(), 15*time.Second)
	hst, err := vm1.ls.Open(hCtx, link.KindHolder, map[string]string{"session": "fce2e1"})
	hCancel()
	if err != nil {
		t.Fatalf("open holder stream: %v", err)
	}
	hw := proto.NewWriter(hst)
	hr := bufio.NewReaderSize(hst, 64<<10)
	_ = hw.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Role: "client"})
	_ = hw.WriteJSON(proto.TAttach, proto.Attach{Cols: 90, Rows: 28})
	_ = hw.WriteJSON(proto.TResize, proto.Resize{Cols: 112, Rows: 34})
	_ = hw.Write(proto.TInput, []byte("stty size; printf '\\033[38;2;9;8;7mPTY_UTF8_é\\033[0m\\n'\n"))
	var ptyOut bytes.Buffer
	ptyDone := make(chan struct{})
	go func() {
		defer close(ptyDone)
		for {
			fr, rerr := proto.Read(hr)
			if rerr != nil {
				return
			}
			if fr.Type == proto.TOutput {
				ptyOut.Write(fr.Payload)
				if bytes.Contains(ptyOut.Bytes(), []byte("34 112")) && bytes.Contains(ptyOut.Bytes(), []byte("\x1b[38;2;9;8;7mPTY_UTF8_é\x1b[0m")) {
					return
				}
			}
		}
	}()
	select {
	case <-ptyDone:
	case <-time.After(10 * time.Second):
		t.Fatalf("PTY fidelity check timed out; got:\n%q", ptyOut.String())
	}
	_ = hst.Close()

	// Built-in guest isolation verification (spec 21.5: zero PCI, uid 1000, zero
	// caps, no /dev/kvm or /dev/fuse, /run/<brand>/sys EACCES, lo+dummy0 only,
	// /agent cgroup, oom_score_adj=500, no host home/canary).
	canary := filepath.Join(tmp, "host-canary")
	_ = os.WriteFile(canary, []byte("secret"), 0o600)
	isoScript := `
import os, socket, sys
brand = os.environ["ESCAPE_BRAND"]
assert os.getuid() == 1000 and os.geteuid() == 1000, f"uid={os.getuid()}"
status = open("/proc/self/status").read()
for k in ("CapEff:\t0000000000000000", "CapPrm:\t0000000000000000"):
    assert k in status, f"missing {k}"
assert not os.path.exists("/dev/kvm"), "/dev/kvm visible"
assert not os.path.exists("/dev/fuse"), "/dev/fuse visible"
assert not os.path.exists("/dev/vhost-vsock"), "/dev/vhost-vsock visible"
assert not os.path.exists(os.environ["ESCAPE_HOST_CANARY"]), "host canary visible"
pci_dir = "/sys/bus/pci/devices"
assert (not os.path.exists(pci_dir)) or os.listdir(pci_dir) == [], f"PCI devices present: {os.listdir(pci_dir)}"
ifaces = set(os.listdir("/sys/class/net"))
assert ifaces <= {"lo", "dummy0", "dummy0p"}, f"unexpected net ifaces: {ifaces}"
try:
    os.listdir(f"/run/{brand}/sys")
    raise AssertionError("listed /run/<brand>/sys")
except PermissionError:
    pass
cg = open("/proc/self/cgroup").read()
assert "/agent" in cg, f"cgroup={cg}"
assert open("/proc/self/oom_score_adj").read().strip() == "500", "oom_score_adj != 500"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(1.0)
try:
    s.connect(("1.1.1.1", 53))
    s.send(b"x")
    s.recv(16)
    raise AssertionError("UDP succeeded")
except OSError:
    pass
s.close()
print("FIRECRACKER_ISO_OK")
`
	isoEnv := []string{
		"ESCAPE_BRAND=" + brand.Name,
		"ESCAPE_HOST_CANARY=" + canary,
	}
	isoOut, isoErr, isoCode := runExec(vm1, 3, "iso", []string{"python3", "-c", isoScript}, isoEnv, nil)
	if isoCode != 0 || !strings.Contains(isoOut, "FIRECRACKER_ISO_OK") {
		t.Fatalf("Firecracker guest isolation checks failed (code=%d):\nstdout:\n%s\nstderr:\n%s", isoCode, isoOut, isoErr)
	}

	// Run full escape.py --microvm inside Firecracker when FIRECRACKER_ESCAPE_PY is provided.
	if escPath := os.Getenv("FIRECRACKER_ESCAPE_PY"); escPath != "" {
		escSrc, err := os.ReadFile(filepath.Clean(escPath))
		if err != nil {
			t.Fatalf("read escape.py: %v", err)
		}
		escEnv := []string{
			"ESCAPE_WALL=microvm",
			"ESCAPE_BRAND=" + brand.Name,
			"ESCAPE_HOST_HOME=" + os.Getenv("HOME"),
			"ESCAPE_HOST_CANARY=" + canary,
			"ESCAPE_HOST_PID=" + strconv.Itoa(os.Getpid()),
			"ESCAPE_HOST_RUNTIME=" + os.Getenv("XDG_RUNTIME_DIR"),
			"ESCAPE_WORKSPACE=/work",
		}
		escOut, escErr, escCode := runExec(vm1, 4, "escape", []string{
			"/bin/sh", "-c", "cat > /work/escape.py && python3 /work/escape.py --microvm",
		}, escEnv, escSrc)
		if escCode != 0 || !strings.Contains(escOut, "escape suite (microvm): all checks passed") {
			t.Fatalf("escape.py --microvm failed inside Firecracker (code=%d):\nstdout:\n%s\nstderr:\n%s", escCode, escOut, escErr)
		}
		t.Logf("Firecracker escape suite:\n%s", strings.TrimSpace(escOut))
	}

	// Clean stop via ctl stop -> guest shutdownMicroVM (LINUX_REBOOT_CMD_RESTART) -> exit 0.
	stopArgs, _ := json.Marshal(map[string]any{"grace_ms": 3000})
	_ = vm1.ctlW.WriteJSONCtx(context.Background(), proto.TRequest, proto.Request{ID: 5, Op: "stop", Args: stopArgs})
	ex := vm1.sb.Wait()
	_ = vm1.ls.Close()
	if err := vm1.sb.Destroy(); err != nil {
		t.Fatalf("Destroy(boot1): %v", err)
	}
	if ex.Code != 0 {
		t.Fatalf("Firecracker clean stop exit = %+v, want code 0\nstderr:\n%s", ex, vm1.sb.Stderr())
	}

	// Boot 2 (cold wake): /work/keep.txt persisted, /home/agent/.bashrc reset.
	vm2 := bootOnce("fce2e2")
	out2, errOut2, code2 := runExec(vm2, 2, "wake", []string{
		"/bin/sh", "-c",
		"cat /work/keep.txt && test ! -e /home/agent/.bashrc && echo WAKE_OK",
	}, nil, nil)
	if code2 != 0 || !strings.Contains(out2, "FC_KEEP_MARKER") || !strings.Contains(out2, "WAKE_OK") {
		t.Fatalf("cold wake check failed (code=%d): out=%q err=%q", code2, out2, errOut2)
	}
	// Verify SendCtrlAltDel API succeeds (HTTP 204) and closing the vsock link
	// cleanly shuts down wall-init via LINUX_REBOOT_CMD_RESTART -> exit 0.
	stopCtx, stopCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer stopCancel()
	if err := NewClient(cfg.APISocket, TransportMMIO).SendCtrlAltDel(stopCtx); err != nil {
		t.Fatalf("SendCtrlAltDel API: %v", err)
	}
	_ = vm2.ls.Close()
	ex2 := vm2.sb.Wait()
	if err := vm2.sb.Destroy(); err != nil {
		t.Fatalf("Destroy(boot2): %v", err)
	}
	if ex2.Code != 0 {
		t.Fatalf("Firecracker link-close clean exit = %+v, want code 0\nstderr:\n%s", ex2, vm2.sb.Stderr())
	}
	if _, err := os.Stat(cfg.ConfigPath); !os.IsNotExist(err) {
		t.Errorf("fc.json still exists after Destroy")
	}
	if _, err := os.Stat(diskPath); err != nil {
		t.Errorf("session disk.img should be preserved after Destroy: %v", err)
	}
}
