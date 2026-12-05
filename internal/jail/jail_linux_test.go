//go:build linux

package jail

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	seccomp "github.com/elastic/go-seccomp-bpf"
	"github.com/elastic/go-seccomp-bpf/arch"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

const (
	testProbeSubcmd     = "jail-test-probe"
	testCapDropSubcmd   = "jail-test-capdrop"
	testStageHoldSubcmd = "jail-test-stage-hold"
)

func TestMain(m *testing.M) {
	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case ExecSubcommand:
			if err := RunExec(os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "%v\n", err)
				os.Exit(1)
			}
			os.Exit(0)
		case testProbeSubcmd:
			runTestProbe(os.Args[2:])
			os.Exit(0)
		case testCapDropSubcmd:
			runTestCapDrop()
			os.Exit(0)
		case testStageHoldSubcmd:
			runTestStageHold(os.Args[2:])
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

type probeReport struct {
	HomeBlocked     bool   `json:"home_blocked"`
	HomeErr         string `json:"home_err,omitempty"`
	SecretBlocked   bool   `json:"secret_blocked"`
	SecretErr       string `json:"secret_err,omitempty"`
	TCPBlocked      bool   `json:"tcp_blocked"`
	TCPErr          string `json:"tcp_err,omitempty"`
	PtraceBlocked   bool   `json:"ptrace_blocked"`
	PtraceErrno     int    `json:"ptrace_errno,omitempty"`
	ProcMemBlocked  bool   `json:"proc_mem_blocked"`
	ProcMemErr      string `json:"proc_mem_err,omitempty"`
	UnshareBlocked  bool   `json:"unshare_blocked"`
	UnshareErrno    int    `json:"unshare_errno,omitempty"`
	Clone3Errno     int    `json:"clone3_errno,omitempty"`
	ReadAllowed     string `json:"read_allowed,omitempty"`
	TruncateBlocked bool   `json:"truncate_blocked,omitempty"`
	WriteAllowedOK  bool   `json:"write_allowed_ok,omitempty"`
	FD3Data         string `json:"fd3_data,omitempty"`
	NoNewPrivs      string `json:"no_new_privs,omitempty"`
	CapEff          string `json:"cap_eff,omitempty"`
	StatusGroups    int    `json:"status_groups,omitempty"`
	GetGroups       []int  `json:"get_groups,omitempty"`
	OpenExtraOK     bool   `json:"open_extra_ok,omitempty"`
	OpenExtraErr    string `json:"open_extra_err,omitempty"`
	KVMIoctlAPI     int    `json:"kvm_ioctl_api,omitempty"`
}

func runTestProbe(args []string) {
	fs := flag.NewFlagSet(testProbeSubcmd, flag.ExitOnError)
	homePath := fs.String("home", "", "")
	secretPath := fs.String("secret", "", "")
	tcpAddr := fs.String("tcp", "", "")
	parentPID := fs.Int("parent-pid", 0, "")
	readFile := fs.String("read-file", "", "")
	writeFile := fs.String("write-file", "", "")
	readFD3 := fs.Bool("fd3", false, "")
	openExtra := fs.String("open-extra", "", "")
	kvmDev := fs.String("kvm", "", "")
	_ = fs.Parse(args)

	var rep probeReport

	if *homePath != "" {
		f, err := os.Open(*homePath)
		if err != nil {
			rep.HomeBlocked = true
			rep.HomeErr = err.Error()
		} else {
			_ = f.Close()
		}
	}

	if *secretPath != "" {
		if _, err := os.ReadFile(*secretPath); err != nil {
			rep.SecretBlocked = true
			rep.SecretErr = err.Error()
		}
	}

	if *tcpAddr != "" {
		conn, err := net.DialTimeout("tcp", *tcpAddr, 2*time.Second)
		if err != nil {
			rep.TCPBlocked = true
			rep.TCPErr = err.Error()
		} else {
			_ = conn.Close()
		}
	}

	if *parentPID > 0 {
		_, _, errno := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_ATTACH, uintptr(*parentPID), 0, 0, 0, 0)
		if errno != 0 {
			rep.PtraceBlocked = true
			rep.PtraceErrno = int(errno)
		} else {
			_, _, _ = unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_DETACH, uintptr(*parentPID), 0, 0, 0, 0)
		}

		f, err := os.Open(fmt.Sprintf("/proc/%d/mem", *parentPID))
		if err != nil {
			rep.ProcMemBlocked = true
			rep.ProcMemErr = err.Error()
		} else {
			_ = f.Close()
		}
	}

	if err := unix.Unshare(unix.CLONE_NEWUSER); err != nil {
		rep.UnshareBlocked = true
		var errno syscall.Errno
		if errors.As(err, &errno) {
			rep.UnshareErrno = int(errno)
		}
	}

	_, _, c3 := unix.Syscall(unix.SYS_CLONE3, 0, 0, 0)
	rep.Clone3Errno = int(c3)

	if *readFile != "" {
		if b, err := os.ReadFile(*readFile); err == nil {
			rep.ReadAllowed = strings.TrimSpace(string(b))
		}
		if err := os.Truncate(*readFile, 0); err != nil {
			rep.TruncateBlocked = true
		}
	}

	if *writeFile != "" {
		if err := os.WriteFile(*writeFile, []byte("ok\n"), 0o600); err == nil {
			rep.WriteAllowedOK = true
		}
	}

	if *readFD3 {
		f := os.NewFile(3, "fd3")
		if f != nil {
			b, _ := io.ReadAll(io.LimitReader(f, 4096))
			_ = f.Close()
			rep.FD3Data = strings.TrimSpace(string(b))
		}
	}

	if b, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			switch {
			case strings.HasPrefix(line, "NoNewPrivs:"):
				rep.NoNewPrivs = strings.TrimSpace(strings.TrimPrefix(line, "NoNewPrivs:"))
			case strings.HasPrefix(line, "CapEff:"):
				rep.CapEff = strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
			case strings.HasPrefix(line, "Groups:"):
				rep.StatusGroups = len(strings.Fields(strings.TrimPrefix(line, "Groups:")))
			}
		}
	}
	if gs, err := os.Getgroups(); err == nil {
		rep.GetGroups = gs
	}

	if *openExtra != "" {
		f, err := os.Open(*openExtra)
		if err != nil {
			rep.OpenExtraErr = err.Error()
		} else {
			var buf [1]byte
			_, rerr := f.Read(buf[:])
			_ = f.Close()
			if rerr == nil || errors.Is(rerr, io.EOF) {
				rep.OpenExtraOK = true
			} else {
				rep.OpenExtraErr = rerr.Error()
			}
		}
	}

	if *kvmDev != "" {
		fd, err := unix.Open(*kvmDev, unix.O_RDWR|unix.O_CLOEXEC, 0)
		if err == nil {
			// KVM_GET_API_VERSION = 0xae00
			v, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), 0xae00, 0)
			_ = unix.Close(fd)
			if errno == 0 {
				rep.KVMIoctlAPI = int(v)
			}
		}
	}

	_ = json.NewEncoder(os.Stdout).Encode(rep)
}

func runProbeCmd(t *testing.T, cmd *exec.Cmd, userFileCount int) probeReport {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Start()
	CloseInternalFiles(cmd, userFileCount)
	if err != nil {
		t.Fatalf("start jailed command: %v", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("jailed command failed: %v\nstdout: %s\nstderr: %s", err, stdout.String(), stderr.String())
	}
	var rep probeReport
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &rep); err != nil {
		t.Fatalf("decode probe report: %v\nraw stdout: %q\nstderr: %s", err, stdout.String(), stderr.String())
	}
	return rep
}

func startLocalTCPServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen 127.0.0.1:0: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return ln.Addr().String()
}

func TestSeccompBPFAssembles(t *testing.T) {
	for _, prof := range []Profile{"", ProfileVMM, ProfileConverter, ProfileGit, ProfileEgress} {
		for _, nm := range []NetMode{NetNone, NetHost} {
			raw, err := SeccompBPF(prof, nm)
			if err != nil {
				t.Fatalf("SeccompBPF(%q, %d): %v", prof, nm, err)
			}
			if len(raw) == 0 || len(raw)%8 != 0 {
				t.Fatalf("SeccompBPF(%q, %d) len=%d, want non-zero multiple of 8", prof, nm, len(raw))
			}
			// Instruction 0 must load seccomp_data.arch (offset 4) for host-ABI guard.
			firstOp := binary.NativeEndian.Uint16(raw[0:2])
			firstK := binary.NativeEndian.Uint32(raw[4:8])
			if firstOp != 0x20 || firstK != 4 {
				t.Fatalf("first BPF inst op=0x%x k=%d, want 0x20/4 (LD arch)", firstOp, firstK)
			}
		}
	}
}

func makeSeccompData(nr, auditArch uint32, args ...uint64) []byte {
	// golang.org/x/net/bpf.VM evaluates LoadAbsolute in network byte order
	// (big-endian per 32-bit word), whereas Linux seccomp accesses 32-bit words
	// of struct seccomp_data in native endianness (with arg low word at +0 and
	// high word at +4 on little-endian hosts).
	buf := make([]byte, 64)
	binary.BigEndian.PutUint32(buf[0:4], nr)
	binary.BigEndian.PutUint32(buf[4:8], auditArch)
	for i := 0; i < len(args) && i < 6; i++ {
		off := 16 + i*8
		lo := uint32(args[i])
		hi := uint32(args[i] >> 32)
		binary.BigEndian.PutUint32(buf[off:off+4], lo)
		binary.BigEndian.PutUint32(buf[off+4:off+8], hi)
	}
	return buf
}

func runSeccompVM(t *testing.T, raw []bpf.RawInstruction, data []byte) uint32 {
	t.Helper()
	var insts []bpf.Instruction
	for _, r := range raw {
		insts = append(insts, r.Disassemble())
	}
	vm, err := bpf.NewVM(insts)
	if err != nil {
		t.Fatalf("bpf.NewVM: %v", err)
	}
	res, err := vm.Run(data)
	if err != nil {
		t.Fatalf("vm.Run: %v", err)
	}
	return uint32(res)
}

func TestSeccompBPFVMNoAccumulatorClobber(t *testing.T) {
	info, err := arch.GetInfo("")
	if err != nil {
		t.Fatalf("arch.GetInfo: %v", err)
	}
	hostArch := uint32(info.ID)
	wantAllow := uint32(seccomp.ActionAllow)
	wantEPERM := uint32(actionEPERM)
	wantENOSYS := uint32(actionENOSYS)
	wantKill := uint32(seccomp.ActionKillProcess)

	noneRaw, err := SeccompInstructions(ProfileVMM, NetNone)
	if err != nil {
		t.Fatalf("SeccompInstructions(NetNone): %v", err)
	}
	hostRaw, err := SeccompInstructions(ProfileEgress, NetHost)
	if err != nil {
		t.Fatalf("SeccompInstructions(NetHost): %v", err)
	}

	// Pick a foreign audit arch distinct from hostArch.
	foreignArch := uint32(unix.AUDIT_ARCH_I386)
	if hostArch == foreignArch {
		foreignArch = uint32(unix.AUDIT_ARCH_AARCH64)
	}

	cases := []struct {
		name     string
		raw      []bpf.RawInstruction
		data     []byte
		wantCode uint32
	}{
		{
			name:     "foreign ABI killed",
			raw:      noneRaw,
			data:     makeSeccompData(unix.SYS_GETPID, foreignArch),
			wantCode: wantKill,
		},
		{
			name:     "clone with CLONE_NEWUSER refused",
			raw:      noneRaw,
			data:     makeSeccompData(unix.SYS_CLONE, hostArch, unix.CLONE_NEWUSER),
			wantCode: wantEPERM,
		},
		{
			name:     "clone with flags == 41 (amd64 SYS_socket) allowed under NetNone",
			raw:      noneRaw,
			data:     makeSeccompData(unix.SYS_CLONE, hostArch, 41),
			wantCode: wantAllow,
		},
		{
			name:     "clone with flags == 198 (arm64 SYS_socket) allowed under NetNone",
			raw:      noneRaw,
			data:     makeSeccompData(unix.SYS_CLONE, hostArch, 198),
			wantCode: wantAllow,
		},
		{
			name:     "clone with flags == SYS_SOCKET allowed under NetHost",
			raw:      hostRaw,
			data:     makeSeccompData(unix.SYS_CLONE, hostArch, unix.SYS_SOCKET),
			wantCode: wantAllow,
		},
		{
			name:     "clone3 returns ENOSYS",
			raw:      noneRaw,
			data:     makeSeccompData(unix.SYS_CLONE3, hostArch, 0, 0),
			wantCode: wantENOSYS,
		},
		{
			name:     "ptrace refused",
			raw:      noneRaw,
			data:     makeSeccompData(unix.SYS_PTRACE, hostArch, unix.PTRACE_ATTACH, 1),
			wantCode: wantEPERM,
		},
		{
			name:     "socket AF_UNIX allowed under NetNone",
			raw:      noneRaw,
			data:     makeSeccompData(unix.SYS_SOCKET, hostArch, unix.AF_UNIX, unix.SOCK_STREAM, 0),
			wantCode: wantAllow,
		},
		{
			name:     "socket AF_INET refused under NetNone",
			raw:      noneRaw,
			data:     makeSeccompData(unix.SYS_SOCKET, hostArch, unix.AF_INET, unix.SOCK_STREAM, 0),
			wantCode: wantEPERM,
		},
		{
			name:     "socket AF_VSOCK refused under NetNone",
			raw:      noneRaw,
			data:     makeSeccompData(unix.SYS_SOCKET, hostArch, unix.AF_VSOCK, unix.SOCK_STREAM, 0),
			wantCode: wantEPERM,
		},
		{
			name:     "socket AF_VSOCK refused under NetHost",
			raw:      hostRaw,
			data:     makeSeccompData(unix.SYS_SOCKET, hostArch, unix.AF_VSOCK, unix.SOCK_STREAM, 0),
			wantCode: wantEPERM,
		},
		{
			name:     "socket AF_NETLINK NETLINK_AUDIT refused under NetHost",
			raw:      hostRaw,
			data:     makeSeccompData(unix.SYS_SOCKET, hostArch, unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_AUDIT),
			wantCode: wantEPERM,
		},
		{
			name:     "socket AF_NETLINK NETLINK_ROUTE allowed under NetHost",
			raw:      hostRaw,
			data:     makeSeccompData(unix.SYS_SOCKET, hostArch, unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_ROUTE),
			wantCode: wantAllow,
		},
		{
			name:     "unshare CLONE_NEWTIME refused",
			raw:      noneRaw,
			data:     makeSeccompData(unix.SYS_UNSHARE, hostArch, unix.CLONE_NEWTIME),
			wantCode: wantEPERM,
		},
		{
			name:     "socket AF_INET6 allowed under NetHost",
			raw:      hostRaw,
			data:     makeSeccompData(unix.SYS_SOCKET, hostArch, unix.AF_INET6, unix.SOCK_STREAM, 0),
			wantCode: wantAllow,
		},
		{
			name:     "socket AF_PACKET refused under NetHost",
			raw:      hostRaw,
			data:     makeSeccompData(unix.SYS_SOCKET, hostArch, unix.AF_PACKET, unix.SOCK_RAW, 0),
			wantCode: wantEPERM,
		},
		{
			name:     "socket AF_INET allowed under NetHost",
			raw:      hostRaw,
			data:     makeSeccompData(unix.SYS_SOCKET, hostArch, unix.AF_INET, unix.SOCK_STREAM, 0),
			wantCode: wantAllow,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := runSeccompVM(t, tc.raw, tc.data); got != tc.wantCode {
				t.Errorf("BPF VM returned 0x%x, want 0x%x", got, tc.wantCode)
			}
		})
	}
}

func TestCommandRefusesLowLandlockABIWithoutUserNS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	for _, abi := range []int{0, 1, 2} {
		d := defaultDeps()
		d.userns = func(context.Context, string) bool { return false }
		d.landlockABI = func() int { return abi }
		d.selfExe = func() (string, error) { return selfExe, nil }

		cmd, err := commandWithDeps(ctx, Spec{
			Argv:    []string{selfExe, testProbeSubcmd},
			Net:     NetNone,
			Seccomp: ProfileGit,
		}, d)
		if err == nil {
			CloseInternalFiles(cmd, 0)
			t.Fatalf("ABI %d without userns: commandWithDeps succeeded, want refusal", abi)
		}
		if !strings.Contains(err.Error(), "Landlock ABI 3") || !strings.Contains(err.Error(), "Try:") {
			t.Errorf("ABI %d error = %q, want ABI 3 refusal with Try:", abi, err.Error())
		}
	}

	// ABI 3 without userns must succeed in building the jail-exec command.
	d := defaultDeps()
	d.userns = func(context.Context, string) bool { return false }
	d.landlockABI = func() int { return 3 }
	d.selfExe = func() (string, error) { return selfExe, nil }
	cmd, err := commandWithDeps(ctx, Spec{
		Argv:    []string{selfExe, testProbeSubcmd},
		Net:     NetNone,
		Seccomp: ProfileGit,
	}, d)
	if err != nil {
		t.Fatalf("ABI 3 without userns failed: %v", err)
	}
	defer CloseInternalFiles(cmd, 0)
	if cmd.SysProcAttr != nil && cmd.SysProcAttr.Credential != nil {
		t.Fatalf("command must not set Credential/setgroups: %+v", cmd.SysProcAttr.Credential)
	}
}

func TestUsernsMatchesLiveTmpfsProbe(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got := Userns()
	want := probeUserNS(ctx, "")
	if got != want {
		t.Fatalf("Userns() = %v, fresh tmpfs-in-userns probe = %v", got, want)
	}
}

func TestJailLimitsBothModes(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		t.Fatalf("UserHomeDir: %v", err)
	}
	if f, err := os.Open(home); err != nil {
		t.Skipf("parent cannot open $HOME (%s): %v", home, err)
	} else {
		_ = f.Close()
	}

	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	tcpAddr := startLocalTCPServer(t)

	tmp := t.TempDir()
	secretFile := filepath.Join(tmp, "unbound-secret.txt")
	roFile := filepath.Join(tmp, "allowed-ro.txt")
	rwDir := filepath.Join(tmp, "allowed-rw")
	if err := os.WriteFile(secretFile, []byte("TOP-SECRET\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(roFile, []byte("HELLO-RO\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(rwDir, 0o700); err != nil {
		t.Fatal(err)
	}

	modes := []struct {
		name      string
		wantNS    bool
		withRules bool
	}{
		{name: "with_userns_bwrap", wantNS: true},
		{name: "with_userns_bwrap_and_landlock", wantNS: true, withRules: true},
		{name: "without_userns_landlock_seccomp", wantNS: false},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			d := defaultDeps()
			d.selfExe = func() (string, error) { return selfExe, nil }

			if mode.wantNS {
				if !probeUserNS(ctx, "") {
					t.Skip("user namespaces with tmpfs mount are unavailable on this host")
				}
				if mode.withRules && landlockKernelABI() < 1 {
					t.Skip("Landlock unavailable on this kernel")
				}
			} else {
				if abi := landlockKernelABI(); abi < MinNoUserNSLandlockABI {
					t.Skipf("kernel Landlock ABI %d is below %d", abi, MinNoUserNSLandlockABI)
				}
				d.userns = func(context.Context, string) bool { return false }
			}

			rPipe, wPipe, err := os.Pipe()
			if err != nil {
				t.Fatalf("os.Pipe: %v", err)
			}
			defer rPipe.Close()
			if _, err := io.WriteString(wPipe, "FD3-PAYLOAD\n"); err != nil {
				_ = wPipe.Close()
				t.Fatalf("write pipe: %v", err)
			}
			_ = wPipe.Close()

			outFile := filepath.Join(rwDir, mode.name+".out")
			spec := Spec{
				Argv: []string{
					selfExe, testProbeSubcmd,
					"--home", home,
					"--secret", secretFile,
					"--tcp", tcpAddr,
					"--parent-pid", strconv.Itoa(os.Getpid()),
					"--read-file", roFile,
					"--write-file", outFile,
					"--fd3",
				},
				Net: NetNone,
				Binds: []Bind{
					{Src: roFile, Mode: BindRO},
					{Src: rwDir, Mode: BindRW},
				},
				Seccomp:    ProfileConverter,
				Files:      []*os.File{rPipe},
				ExecHelper: selfExe,
			}
			if mode.withRules {
				spec.Rules = []PathRule{
					{Path: roFile, Write: false},
					{Path: rwDir, Write: true},
				}
			}

			cmd, err := commandWithDeps(ctx, spec, d)
			if err != nil {
				t.Fatalf("commandWithDeps: %v", err)
			}
			rep := runProbeCmd(t, cmd, len(spec.Files))

			if !rep.HomeBlocked {
				t.Errorf("jailed command opened $HOME (%s) unexpectedly", home)
			}
			if !rep.SecretBlocked {
				t.Errorf("jailed command read unbound secret file %s unexpectedly", secretFile)
			}
			if !rep.TCPBlocked {
				t.Errorf("jailed command connected to TCP %s despite NetNone", tcpAddr)
			}
			if !rep.PtraceBlocked {
				t.Errorf("jailed command attached ptrace to parent PID %d unexpectedly", os.Getpid())
			}
			if !rep.ProcMemBlocked {
				t.Errorf("jailed command opened /proc/%d/mem unexpectedly", os.Getpid())
			}
			if !rep.UnshareBlocked {
				t.Errorf("jailed command called unshare(CLONE_NEWUSER) unexpectedly")
			}
			if rep.Clone3Errno != int(unix.ENOSYS) {
				t.Errorf("clone3 errno = %d, want ENOSYS (%d)", rep.Clone3Errno, unix.ENOSYS)
			}
			if rep.NoNewPrivs != "1" {
				t.Errorf("NoNewPrivs = %q, want 1", rep.NoNewPrivs)
			}
			if rep.CapEff != "0000000000000000" {
				t.Errorf("CapEff = %q, want 0000000000000000", rep.CapEff)
			}
			if rep.ReadAllowed != "HELLO-RO" {
				t.Errorf("ReadAllowed = %q, want HELLO-RO", rep.ReadAllowed)
			}
			if !rep.TruncateBlocked {
				t.Errorf("jailed command truncated read-only file %s unexpectedly", roFile)
			}
			if !rep.WriteAllowedOK {
				t.Errorf("WriteAllowedOK = false, want true for bound RW dir %s", rwDir)
			}
			if rep.FD3Data != "FD3-PAYLOAD" {
				t.Errorf("FD3Data = %q, want FD3-PAYLOAD", rep.FD3Data)
			}
		})
	}
}

func TestJailNetHostAllowsTCPBothModes(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		t.Fatalf("UserHomeDir: %v", err)
	}
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	tcpAddr := startLocalTCPServer(t)

	for _, wantNS := range []bool{true, false} {
		name := "without_userns"
		if wantNS {
			name = "with_userns"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			d := defaultDeps()
			d.selfExe = func() (string, error) { return selfExe, nil }
			if wantNS {
				if !probeUserNS(ctx, "") {
					t.Skip("user namespaces with tmpfs mount are unavailable on this host")
				}
			} else {
				if abi := landlockKernelABI(); abi < MinNoUserNSLandlockABI {
					t.Skipf("kernel Landlock ABI %d is below %d", abi, MinNoUserNSLandlockABI)
				}
				d.userns = func(context.Context, string) bool { return false }
			}

			spec := egressSpec([]string{
				selfExe, testProbeSubcmd,
				"--home", home,
				"--tcp", tcpAddr,
				"--parent-pid", strconv.Itoa(os.Getpid()),
			}, nil)
			spec.ExecHelper = selfExe

			cmd, err := commandWithDeps(ctx, spec, d)
			if err != nil {
				t.Fatalf("commandWithDeps: %v", err)
			}
			rep := runProbeCmd(t, cmd, 0)

			if rep.TCPBlocked {
				t.Errorf("NetHost egress jail unexpectedly blocked TCP to %s: %s", tcpAddr, rep.TCPErr)
			}
			if !rep.HomeBlocked {
				t.Errorf("NetHost egress jail opened $HOME unexpectedly")
			}
			if !rep.PtraceBlocked || !rep.ProcMemBlocked {
				t.Errorf("NetHost egress jail failed ptrace/proc-mem check: %+v", rep)
			}
		})
	}
}

// findGroupOnlyReadableFile returns a host file owned by root:<supp-gid> (where
// mode has group-read and no world-read) that the current process can open
// solely because of its supplementary group list.
func findGroupOnlyReadableFile(hostGroups []int, primaryGID int) string {
	supp := map[uint32]bool{}
	for _, g := range hostGroups {
		if g != primaryGID {
			supp[uint32(g)] = true
		}
	}
	if len(supp) == 0 {
		return ""
	}
	entries, err := os.ReadDir("/var/log")
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		p := filepath.Join("/var/log", e.Name())
		fi, err := os.Stat(p)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			continue
		}
		// Require owner != us, world-read == 0, group-read != 0, and GID in our supplementary groups.
		if int(st.Uid) == os.Getuid() || st.Mode&0o004 != 0 || st.Mode&0o040 == 0 || !supp[st.Gid] {
			continue
		}
		if f, err := os.Open(p); err == nil {
			_ = f.Close()
			return p
		}
	}
	return ""
}

func TestVMMJailKeepsGroupsNeverCallsSetgroups(t *testing.T) {
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	hostGroups, err := os.Getgroups()
	if err != nil {
		t.Fatalf("os.Getgroups: %v", err)
	}
	groupFile := findGroupOnlyReadableFile(hostGroups, os.Getgid())

	kvmAccessible := false
	if fd, err := unix.Open("/dev/kvm", unix.O_RDWR|unix.O_CLOEXEC, 0); err == nil {
		_ = unix.Close(fd)
		kvmAccessible = true
	}

	for _, wantNS := range []bool{true, false} {
		name := "without_userns"
		if wantNS {
			name = "with_userns"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			d := defaultDeps()
			d.selfExe = func() (string, error) { return selfExe, nil }
			if wantNS {
				if !probeUserNS(ctx, "") {
					t.Skip("user namespaces with tmpfs mount are unavailable on this host")
				}
			} else {
				if abi := landlockKernelABI(); abi < MinNoUserNSLandlockABI {
					t.Skipf("kernel Landlock ABI %d is below %d", abi, MinNoUserNSLandlockABI)
				}
				d.userns = func(context.Context, string) bool { return false }
			}

			argv := []string{selfExe, testProbeSubcmd}
			var roPaths []string
			if groupFile != "" {
				roPaths = append(roPaths, groupFile)
				argv = append(argv, "--open-extra", groupFile)
			}
			if kvmAccessible {
				argv = append(argv, "--kvm", "/dev/kvm")
			}

			spec := VMMSpec(argv, roPaths, nil)
			// Only bind /dev/kvm in bwrap when /dev/kvm exists on this host.
			if _, statErr := os.Stat("/dev/kvm"); statErr != nil {
				spec.Binds = spec.Binds[1:]
			}
			spec.ExecHelper = selfExe

			cmd, err := commandWithDeps(ctx, spec, d)
			if err != nil {
				t.Fatalf("commandWithDeps: %v", err)
			}
			if cmd.SysProcAttr != nil && cmd.SysProcAttr.Credential != nil {
				t.Fatalf("vmm jail must never set Credential/setgroups: %+v", cmd.SysProcAttr.Credential)
			}
			rep := runProbeCmd(t, cmd, 0)

			// Neither bwrap nor jail-exec calls setgroups(2), so every host
			// supplementary group remains present in the kernel cred.
			if rep.StatusGroups != len(hostGroups) {
				t.Errorf("vmm jail Groups count = %d, want %d (host groups: %v)", rep.StatusGroups, len(hostGroups), hostGroups)
			}
			if !wantNS {
				if len(rep.GetGroups) != len(hostGroups) {
					t.Errorf("no-userns vmm jail Getgroups = %v, want %v", rep.GetGroups, hostGroups)
				}
			}
			if groupFile != "" && !rep.OpenExtraOK {
				t.Errorf("vmm jail failed to open supplementary-group-only file %s: %s", groupFile, rep.OpenExtraErr)
			}
			if kvmAccessible && rep.KVMIoctlAPI != 12 {
				t.Errorf("vmm jail KVM_GET_API_VERSION = %d, want 12", rep.KVMIoctlAPI)
			}
		})
	}
}

func TestJailGitBundleBothModes(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not installed")
	}
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	outDir := filepath.Join(tmp, "out")
	if err := os.MkdirAll(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		c := exec.CommandContext(ctx, gitBin, append([]string{"-C", repo}, args...)...)
		c.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"HOME=" + tmp,
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@example.invalid",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@example.invalid",
		}
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "hello.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "hello.txt")
	runGit("commit", "-q", "-m", "initial")

	for _, wantNS := range []bool{true, false} {
		name := "without_userns"
		if wantNS {
			name = "with_userns"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			d := defaultDeps()
			d.selfExe = func() (string, error) { return selfExe, nil }
			if wantNS {
				if !probeUserNS(ctx, "") {
					t.Skip("user namespaces with tmpfs mount are unavailable on this host")
				}
			} else {
				if abi := landlockKernelABI(); abi < MinNoUserNSLandlockABI {
					t.Skipf("kernel Landlock ABI %d is below %d", abi, MinNoUserNSLandlockABI)
				}
				d.userns = func(context.Context, string) bool { return false }
			}

			bundlePath := filepath.Join(outDir, name+".bundle")
			spec := gitSpec(
				[]string{gitBin, "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "safe.directory=*", "bundle", "create", bundlePath, "HEAD"},
				repo,
				[]string{repo},
				[]string{outDir},
			)
			spec.Env = []string{"GIT_CONFIG_NOSYSTEM=1"}
			spec.ExecHelper = selfExe

			cmd, err := commandWithDeps(ctx, spec, d)
			if err != nil {
				t.Fatalf("commandWithDeps: %v", err)
			}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			startErr := cmd.Start()
			CloseInternalFiles(cmd, 0)
			if startErr != nil {
				t.Fatalf("start jailed git: %v", startErr)
			}
			if err := cmd.Wait(); err != nil {
				t.Fatalf("jailed git bundle create failed: %v\nstderr: %s", err, stderr.String())
			}
			fi, err := os.Stat(bundlePath)
			if err != nil || fi.Size() == 0 {
				t.Fatalf("bundle missing or empty: err=%v fi=%v", err, fi)
			}
		})
	}
}

// buildTestCatELF compiles a tiny static ELF binary that reads each file
// argument in os.Args[1:] and writes its bytes to stdout. Unlike host /usr/bin/cat
// (which on Ubuntu 26.04 is a uutils multi-call binary that refuses argv[0]
// "/proc/self/fd/3"), a standalone ELF exercises execve("/proc/self/fd/3") the
// same way real VMM binaries do.
func buildTestCatELF(t *testing.T) []byte {
	t.Helper()
	dir := t.TempDir()
	src := `package main

import (
	"fmt"
	"io"
	"os"
	"strings"
)

func main() {
	for i := 1; i < len(os.Args); i++ {
		arg := os.Args[i]
		if arg == "--assert-closed" && i+1 < len(os.Args) {
			i++
			if target, err := os.Readlink(os.Args[i]); err == nil && !strings.HasPrefix(target, "anon_inode:") {
				fmt.Fprintf(os.Stderr, "expected %s to be closed (points to %q)\n", os.Args[i], target)
				os.Exit(2)
			}
			continue
		}
		f, err := os.Open(arg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "open %s: %v\n", arg, err)
			os.Exit(1)
		}
		_, err = io.Copy(os.Stdout, f)
		_ = f.Close()
		if err != nil {
			fmt.Fprintf(os.Stderr, "read %s: %v\n", arg, err)
			os.Exit(1)
		}
	}
}
`
	srcPath := filepath.Join(dir, "main.go")
	outPath := filepath.Join(dir, "test-cat")
	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-o", outPath, srcPath)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build test-cat ELF: %v\n%s", err, out)
	}
	b, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func makeTestSealedMemfd(t *testing.T, name string, data []byte, noExec bool) *os.File {
	t.Helper()
	const base = unix.MFD_CLOEXEC | unix.MFD_ALLOW_SEALING
	flags := base | unix.MFD_EXEC
	if noExec {
		flags = base | unix.MFD_NOEXEC_SEAL
	}
	fd, err := unix.MemfdCreate(name, flags)
	if errors.Is(err, unix.EINVAL) {
		if noExec {
			t.Skip("kernel does not support MFD_NOEXEC_SEAL")
		}
		fd, err = unix.MemfdCreate(name, base)
	}
	if err != nil {
		t.Fatalf("MemfdCreate(%s): %v", name, err)
	}
	f := os.NewFile(uintptr(fd), name)
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		t.Fatalf("write memfd: %v", err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		_ = f.Close()
		t.Fatalf("seek memfd: %v", err)
	}
	if _, err := unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_SHRINK|unix.F_SEAL_GROW|unix.F_SEAL_WRITE|unix.F_SEAL_SEAL); err != nil {
		_ = f.Close()
		t.Fatalf("F_ADD_SEALS: %v", err)
	}
	return f
}

func TestJailProcSelfFDMemfdAndRenamedDisk(t *testing.T) {
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	catBytes := buildTestCatELF(t)

	for _, tc := range []struct {
		name           string
		wantNS         bool
		rules          bool
		noExecMemfd    bool
		denyBwrapMemfd bool
	}{
		{name: "bwrap_with_landlock_rules", wantNS: true, rules: true},
		{name: "bwrap_direct_memfd_exec_denied_fallback", wantNS: true, rules: false, denyBwrapMemfd: true},
		{name: "bwrap_with_landlock_memfd_exec_denied_fallback", wantNS: true, rules: true, denyBwrapMemfd: true},
		{name: "bwrap_noexec_memfd_fallback", wantNS: true, rules: true, noExecMemfd: true},
		{name: "no_userns_jail_exec", wantNS: false, rules: false},
		{name: "no_userns_noexec_memfd_fallback", wantNS: false, rules: false, noExecMemfd: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			d := defaultDeps()
			d.selfExe = func() (string, error) { return selfExe, nil }
			if tc.denyBwrapMemfd {
				d.bwrapMemfdExec = func(context.Context, string) bool { return false }
			}
			if tc.wantNS {
				if !probeUserNS(ctx, "") {
					t.Skip("user namespaces with tmpfs mount are unavailable on this host")
				}
				if tc.rules && landlockKernelABI() < 1 {
					t.Skip("Landlock unavailable on this kernel")
				}
			} else {
				if abi := landlockKernelABI(); abi < MinNoUserNSLandlockABI {
					t.Skipf("kernel Landlock ABI %d is below %d", abi, MinNoUserNSLandlockABI)
				}
				d.userns = func(context.Context, string) bool { return false }
			}

			// Prepare a sealed memfd executable (fd 3), a sealed non-exec memfd
			// kernel (fd 4), and a regular disk file (fd 5) whose on-disk path
			// is overwritten by rename before the jail starts.
			binFD := makeTestSealedMemfd(t, "test-bin", catBytes, tc.noExecMemfd)
			defer binFD.Close()
			kernFD := makeTestSealedMemfd(t, "test-kern", []byte("MEMFD_KERN_OK\n"), true)
			defer kernFD.Close()

			dir := t.TempDir()
			diskPath := filepath.Join(dir, "tools.img")
			if err := os.WriteFile(diskPath, []byte("DISK_ORIG_OK\n"), 0o444); err != nil {
				t.Fatal(err)
			}
			diskFD, err := os.Open(diskPath)
			if err != nil {
				t.Fatal(err)
			}
			defer diskFD.Close()
			swapPath := filepath.Join(dir, "tools.evil")
			if err := os.WriteFile(swapPath, []byte("DISK_EVIL_SWAP\n"), 0o444); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(swapPath, diskPath); err != nil {
				t.Fatal(err)
			}

			argv := []string{"/proc/self/fd/3"}
			if tc.wantNS && (tc.rules || tc.denyBwrapMemfd || tc.noExecMemfd) {
				// extraFiles: [3:bin, 4:kern, 5:disk, 6:seccomp, 7:cfg]
				// bwrap closes fd 6, jail-exec closes fd 7 and stages any
				// O_TMPFILE internally with O_CLOEXEC so nothing leaks past fd 5.
				argv = append(argv, "--assert-closed", "/proc/self/fd/6", "--assert-closed", "/proc/self/fd/7")
			} else if !tc.wantNS {
				// extraFiles: [3:bin, 4:kern, 5:disk, 6:cfg]
				argv = append(argv, "--assert-closed", "/proc/self/fd/6")
			}
			argv = append(argv, "/proc/self/fd/4", "/proc/self/fd/5")
			spec := Spec{
				Argv:       argv,
				Net:        NetNone,
				Seccomp:    ProfileVMM,
				Files:      []*os.File{binFD, kernFD, diskFD},
				ExecHelper: selfExe,
			}
			if tc.rules {
				spec.Rules = []PathRule{{Path: "/dev/null", Write: true}}
			}

			cmd, err := commandWithDeps(ctx, spec, d)
			if err != nil {
				t.Fatalf("commandWithDeps: %v", err)
			}
			// Verify no mutable O_TMPFILE is ever handed to bwrap or the caller's
			// ExtraFiles: every internal file beyond spec.Files must be a sealed memfd.
			for i, ef := range cmd.ExtraFiles[len(spec.Files):] {
				if err := verifySealedMemfd(ef); err != nil {
					t.Fatalf("ExtraFiles[%d] is not a sealed memfd: %v", len(spec.Files)+i, err)
				}
			}
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			startErr := cmd.Start()
			CloseInternalFiles(cmd, len(spec.Files))
			if startErr != nil {
				t.Fatalf("start jailed /proc/self/fd/3: %v", startErr)
			}
			if err := cmd.Wait(); err != nil {
				t.Fatalf("jailed /proc/self/fd/3 failed: %v\nstderr: %s", err, stderr.String())
			}
			want := "MEMFD_KERN_OK\nDISK_ORIG_OK\n"
			if stdout.String() != want {
				t.Fatalf("stdout = %q, want %q (stderr=%q)", stdout.String(), want, stderr.String())
			}
		})
	}
}

func TestJailMemfdFallbackRefusesAllNoExecDirsWithTryHint(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	binFD := makeTestSealedMemfd(t, "test-bin", []byte("#!/bin/sh\nexit 0\n"), true)
	defer binFD.Close()

	d := defaultDeps()
	d.selfExe = func() (string, error) { return selfExe, nil }
	d.userns = func(context.Context, string) bool { return false }
	d.landlockABI = func() int { return MinNoUserNSLandlockABI }
	d.execTempDirs = func() []string { return []string{t.TempDir()} }
	d.fstatfsFlags = func(int) (int64, error) { return unix.ST_NOEXEC, nil }

	cmd, err := commandWithDeps(ctx, Spec{
		Argv:       []string{"/proc/self/fd/3"},
		Net:        NetNone,
		Seccomp:    ProfileVMM,
		Files:      []*os.File{binFD},
		ExecHelper: selfExe,
	}, d)
	if cmd != nil {
		CloseInternalFiles(cmd, 1)
	}
	if err == nil {
		t.Fatal("expected error when memfd exec is denied and all temp dirs are mounted noexec")
	}
	if !strings.Contains(err.Error(), "noexec") || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("err = %q, want noexec message and Try: hint", err.Error())
	}

	// Direct staging helper must also reject ST_NOEXEC directories with Try:.
	ops := defaultStageExecOps()
	ops.getDumpable = func() (int, error) { return 0, nil }
	ops.statfsFlags = func(int) (int64, error) { return unix.ST_NOEXEC, nil }
	if rf, serr := stageUnlinkedExecFromFD(binFD, []string{t.TempDir()}, 0, nil, ops); serr == nil {
		_ = rf.Close()
		t.Fatal("stageUnlinkedExecFromFD succeeded on ST_NOEXEC dir")
	} else if !strings.Contains(serr.Error(), "noexec") || !strings.Contains(serr.Error(), "Try:") {
		t.Fatalf("stageUnlinkedExecFromFD err = %q, want noexec + Try:", serr.Error())
	}
}

func watchJailDirInotify(t *testing.T, dir string, mask uint32) func() bool {
	t.Helper()
	ifd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		t.Fatalf("inotify_init1: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(ifd) })
	if _, err := unix.InotifyAddWatch(ifd, dir, mask); err != nil {
		t.Fatalf("inotify_add_watch(%s): %v", dir, err)
	}
	return func() bool {
		var buf [4096]byte
		n, rerr := unix.Read(ifd, buf[:])
		return rerr == nil && n > 0
	}
}

func TestStageUnlinkedExecPreservesSourceOffsetAndClosesWriteFD(t *testing.T) {
	payload := []byte("0123456789ABCDEF")
	src := makeTestSealedMemfd(t, "offset-check", payload, true)
	defer src.Close()
	if _, err := src.Seek(6, io.SeekStart); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	sawInotify := watchJailDirInotify(t, dir, unix.IN_CREATE|unix.IN_MOVED_TO)
	ops := defaultStageExecOps()
	ops.getDumpable = func() (int, error) { return 0, nil }
	ops.enableVerity = func(uintptr) error { return unix.EOPNOTSUPP }
	staged, err := stageUnlinkedExecFromFD(src, []string{dir}, 0, nil, ops)
	if err != nil {
		t.Fatalf("stageUnlinkedExecFromFD: %v", err)
	}
	defer staged.Close()

	if sawInotify() {
		t.Fatal("staging directory saw IN_CREATE/IN_MOVED_TO event; O_TMPFILE|O_EXCL must create no name")
	}

	// Source offset must remain untouched (SectionReader uses pread).
	pos, err := src.Seek(0, io.SeekCurrent)
	if err != nil || pos != 6 {
		t.Fatalf("src offset = %d (err=%v), want 6", pos, err)
	}

	var st unix.Stat_t
	if err := unix.Fstat(int(staged.Fd()), &st); err != nil {
		t.Fatalf("fstat staged: %v", err)
	}
	if st.Nlink != 0 || st.Mode&0o777 != 0o500 {
		t.Fatalf("staged nlink=%d mode=0%o, want nlink=0 mode=0500", st.Nlink, st.Mode&0o777)
	}
	got, err := io.ReadAll(staged)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("staged bytes = %q (err=%v), want %q", got, err, payload)
	}

	// Verify O_TMPFILE|O_EXCL blocks both external O_RDWR opens and linkat.
	procPath := fmt.Sprintf("/proc/self/fd/%d", staged.Fd())
	if badFD, oerr := unix.Open(procPath, unix.O_RDWR|unix.O_CLOEXEC, 0); oerr == nil {
		_ = unix.Close(badFD)
		t.Fatal("open(/proc/self/fd/<staged>, O_RDWR) succeeded; want EACCES")
	} else if !errors.Is(oerr, unix.EACCES) {
		t.Fatalf("open(/proc/self/fd/<staged>, O_RDWR) = %v, want EACCES", oerr)
	}
	if lerr := unix.Linkat(unix.AT_FDCWD, procPath, unix.AT_FDCWD, filepath.Join(dir, "escaped"), unix.AT_SYMLINK_FOLLOW); lerr == nil {
		t.Fatal("linkat succeeded on O_TMPFILE|O_EXCL staged executable")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("dir entries = %v (err=%v), want empty", entries, err)
	}
}

func TestJailMemfdFallbackRefusesWithoutOTmpfileAndBlocksSameUIDWriter(t *testing.T) {
	binFD := makeTestSealedMemfd(t, "test-bin", []byte("#!/bin/sh\nexit 0\n"), false)
	defer binFD.Close()

	t.Run("stageUnlinkedExecFromFD fails closed when O_TMPFILE is unsupported", func(t *testing.T) {
		stagingDir := t.TempDir()
		sawInotify := watchJailDirInotify(t, stagingDir, unix.IN_CREATE|unix.IN_MOVED_TO)

		ops := defaultStageExecOps()
		ops.getDumpable = func() (int, error) { return 0, nil }
		ops.openTmpfile = func(int, uint32) (int, error) { return -1, unix.EOPNOTSUPP }

		rf, err := stageUnlinkedExecFromFD(binFD, []string{stagingDir}, 0, nil, ops)
		if rf != nil {
			_ = rf.Close()
		}
		if err == nil {
			t.Fatal("stageUnlinkedExecFromFD succeeded without O_TMPFILE; must fail closed")
		}
		msg := err.Error()
		if !strings.Contains(msg, "O_TMPFILE") || !strings.Contains(msg, "Try:") {
			t.Fatalf("err = %q, want O_TMPFILE message and Try: hint", msg)
		}
		if sawInotify() {
			t.Fatal("stagingDir saw IN_CREATE/IN_MOVED_TO event; named fallback must not exist")
		}
		entries, err := os.ReadDir(stagingDir)
		if err != nil || len(entries) != 0 {
			t.Fatalf("stagingDir entries = %v (err=%v), want empty", entries, err)
		}
	})

	t.Run("MemFile fails closed when memfd_create is unavailable without creating any disk file", func(t *testing.T) {
		f, err := memFileWith("jail-config", []byte(`{"ok":true}`), func(string, int) (int, error) {
			return -1, unix.ENOSYS
		}, nil)
		if f != nil {
			_ = f.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "sealed memfd") || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("memFileWith(ENOSYS) err = %v, want sealed memfd error + Try:", err)
		}
	})
}

func TestMemFileUsesNoExecSealWhenSupported(t *testing.T) {
	f, err := MemFile("test-data", []byte("abc"))
	if err != nil {
		t.Fatalf("MemFile: %v", err)
	}
	defer f.Close()

	got, err := io.ReadAll(f)
	if err != nil || string(got) != "abc" {
		t.Fatalf("MemFile read = %q (err=%v), want abc", got, err)
	}
	// MemFile seals its memfd against further writes.
	if _, werr := f.Write([]byte("X")); !errors.Is(werr, unix.EPERM) {
		t.Fatalf("write to sealed MemFile = %v, want EPERM", werr)
	}
	// If the kernel supports MFD_NOEXEC_SEAL, MemFile must clear execute bits.
	if probeFD, perr := unix.MemfdCreate("probe-noexec", unix.MFD_CLOEXEC|unix.MFD_NOEXEC_SEAL); perr == nil {
		_ = unix.Close(probeFD)
		var st unix.Stat_t
		if err := unix.Fstat(int(f.Fd()), &st); err != nil {
			t.Fatalf("fstat MemFile: %v", err)
		}
		if st.Mode&0o111 != 0 {
			t.Fatalf("MemFile mode = 0%o, want non-executable mode when MFD_NOEXEC_SEAL is supported", st.Mode)
		}
	}
}

func readProcStatusField(field string) string {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return ""
	}
	prefix := field + ":"
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix))
		}
	}
	return ""
}

func runTestCapDrop() {
	beforeEff := readProcStatusField("CapEff")
	beforePrm := readProcStatusField("CapPrm")
	if err := dropCapabilities(); err != nil {
		fmt.Fprintf(os.Stderr, "dropCapabilities: %v\n", err)
		os.Exit(2)
	}
	out, _ := json.Marshal(map[string]string{
		"before_eff": beforeEff,
		"before_prm": beforePrm,
		"after_eff":  readProcStatusField("CapEff"),
		"after_prm":  readProcStatusField("CapPrm"),
		"after_inh":  readProcStatusField("CapInh"),
		"after_amb":  readProcStatusField("CapAmb"),
	})
	_, _ = os.Stdout.Write(out)
}

func TestRunExecDropsCapabilities(t *testing.T) {
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Run inside an unprivileged user namespace mapped to UID 0 so the child
	// starts with a full non-zero capability set before dropCapabilities().
	cmd := exec.CommandContext(ctx, selfExe, testCapDropSubcmd)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getuid(), Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getgid(), Size: 1},
		},
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		// Fall back to direct dropCapabilities() check when userns creation is unavailable.
		if derr := dropCapabilities(); derr != nil {
			t.Fatalf("dropCapabilities direct fallback: %v (userns err: %v, out: %s)", derr, err, string(out))
		}
		return
	}
	var got map[string]string
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode capdrop output %q: %v", string(out), err)
	}
	const zeroCaps = "0000000000000000"
	if got["before_eff"] == "" || got["before_eff"] == zeroCaps {
		t.Fatalf("expected non-zero initial CapEff inside userns, got %+v", got)
	}
	for _, k := range []string{"after_eff", "after_prm", "after_inh", "after_amb"} {
		if got[k] != zeroCaps {
			t.Errorf("%s = %q, want %s (full=%+v)", k, got[k], zeroCaps, got)
		}
	}
}

func TestBwrapVersionDoesNotHangOnDescendant(t *testing.T) {
	dir := t.TempDir()
	stub := filepath.Join(dir, "bwrap-stub")
	script := "#!/bin/sh\nsleep 5 &\necho 'bubblewrap 0.9.0'\nexit 0\n"
	if err := os.WriteFile(stub, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_ = BwrapVersion(ctx, stub)
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("BwrapVersion hung for %v waiting on background descendant", elapsed)
	}
}
