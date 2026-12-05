//go:build linux

package seccomp

import (
	"encoding/binary"
	"strings"
	"syscall"
	"testing"

	goseccomp "github.com/elastic/go-seccomp-bpf"
	"github.com/elastic/go-seccomp-bpf/arch"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

func makeSeccompData(nr uint32, archID uint32, args ...uint64) []byte {
	var data [64]byte
	// x/net/bpf.VM evaluates LoadAbsolute big-endian per 32-bit word; store
	// fields big-endian so VM evaluation matches Linux seccomp_data semantics.
	binary.BigEndian.PutUint32(data[0:4], nr)
	binary.BigEndian.PutUint32(data[4:8], archID)
	for i := 0; i < len(args) && i < 6; i++ {
		off := 16 + i*8
		binary.BigEndian.PutUint32(data[off:off+4], uint32(args[i]))
		binary.BigEndian.PutUint32(data[off+4:off+8], uint32(args[i]>>32))
	}
	return data[:]
}

func runVM(t *testing.T, raw []bpf.RawInstruction, pkt []byte) uint32 {
	t.Helper()
	insts, allDecoded := bpf.Disassemble(raw)
	if !allDecoded {
		t.Fatal("failed to disassemble BPF instructions")
	}
	vm, err := bpf.NewVM(insts)
	if err != nil {
		t.Fatalf("bpf.NewVM: %v", err)
	}
	got, err := vm.Run(pkt)
	if err != nil {
		t.Fatalf("vm.Run: %v", err)
	}
	return uint32(got)
}

func TestCompilePolicyGuardsABIAndPreservesDefaults(t *testing.T) {
	info, err := arch.GetInfo("")
	if err != nil {
		t.Fatalf("arch.GetInfo: %v", err)
	}
	hostArch := uint32(info.ID)
	foreignArch := hostArch ^ 0x1

	// ActionKillThread has numeric value 0; CompilePolicy must preserve it verbatim.
	killRaw, err := CompilePolicy(goseccomp.Policy{
		DefaultAction: goseccomp.ActionKillThread,
		Syscalls: []goseccomp.SyscallGroup{
			{Action: goseccomp.ActionAllow, Names: []string{"write"}},
		},
	})
	if err != nil {
		t.Fatalf("CompilePolicy(ActionKillThread): %v", err)
	}
	if got := runVM(t, killRaw, makeSeccompData(unix.SYS_GETPID, hostArch)); got != uint32(goseccomp.ActionKillThread) {
		t.Fatalf("ActionKillThread default = 0x%x, want 0x%x", got, uint32(goseccomp.ActionKillThread))
	}
	if got := runVM(t, killRaw, makeSeccompData(unix.SYS_WRITE, hostArch)); got != uint32(goseccomp.ActionAllow) {
		t.Fatalf("allowed write = 0x%x, want ActionAllow", got)
	}
	if got := runVM(t, killRaw, makeSeccompData(unix.SYS_WRITE, foreignArch)); got != uint32(goseccomp.ActionKillProcess) {
		t.Fatalf("foreign ABI = 0x%x, want ActionKillProcess", got)
	}

	// Bare ActionErrno normalises to ActionErrno | EPERM.
	errnoRaw, err := CompilePolicy(goseccomp.Policy{
		DefaultAction: goseccomp.ActionErrno,
		Syscalls: []goseccomp.SyscallGroup{
			{Action: goseccomp.ActionAllow, Names: []string{"write"}},
		},
	})
	if err != nil {
		t.Fatalf("CompilePolicy(ActionErrno): %v", err)
	}
	wantEPERM := uint32(goseccomp.ActionErrno | goseccomp.Action(syscall.EPERM))
	if got := runVM(t, errnoRaw, makeSeccompData(unix.SYS_GETPID, hostArch)); got != wantEPERM {
		t.Fatalf("ActionErrno default = 0x%x, want 0x%x", got, wantEPERM)
	}
}

func TestCompilePolicyReloadsAccumulatorAcrossConditionalStages(t *testing.T) {
	info, err := arch.GetInfo("")
	if err != nil {
		t.Fatalf("arch.GetInfo: %v", err)
	}
	hostArch := uint32(info.ID)
	actionEPERM := goseccomp.ActionErrno | goseccomp.Action(syscall.EPERM)

	// Conditional rule on clone followed by conditional rule on socket:
	// passing clone with arg0 == SYS_SOCKET must not misfire the socket rule.
	raw, err := CompilePolicy(goseccomp.Policy{
		DefaultAction: goseccomp.ActionAllow,
		Syscalls: []goseccomp.SyscallGroup{
			{
				Action: actionEPERM,
				NamesWithCondtions: []goseccomp.NameWithConditions{
					{
						Name: "clone",
						Conditions: []goseccomp.Condition{
							{Argument: 0, Operation: goseccomp.Equal, Value: uint64(unix.CLONE_NEWUSER)},
						},
					},
					{
						Name: "socket",
						Conditions: []goseccomp.Condition{
							{Argument: 0, Operation: goseccomp.Equal, Value: uint64(unix.AF_INET)},
						},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("CompilePolicy(staged conditionals): %v", err)
	}
	if got := runVM(t, raw, makeSeccompData(unix.SYS_CLONE, hostArch, uint64(unix.SYS_SOCKET))); got != uint32(goseccomp.ActionAllow) {
		t.Fatalf("benign clone(SYS_SOCKET) = 0x%x, want ActionAllow", got)
	}
	if got := runVM(t, raw, makeSeccompData(unix.SYS_CLONE, hostArch, uint64(unix.CLONE_NEWUSER))); got != uint32(actionEPERM) {
		t.Fatalf("clone(CLONE_NEWUSER) = 0x%x, want EPERM", got)
	}
	if got := runVM(t, raw, makeSeccompData(unix.SYS_SOCKET, hostArch, uint64(unix.AF_INET))); got != uint32(actionEPERM) {
		t.Fatalf("socket(AF_INET) = 0x%x, want EPERM", got)
	}
	if got := runVM(t, raw, makeSeccompData(unix.SYS_SOCKET, hostArch, uint64(unix.AF_UNIX))); got != uint32(goseccomp.ActionAllow) {
		t.Fatalf("socket(AF_UNIX) = 0x%x, want ActionAllow", got)
	}
}

func TestCompilePolicyInvalidAndEncodeSockFilters(t *testing.T) {
	if _, err := CompilePolicy(goseccomp.Policy{
		DefaultAction: goseccomp.ActionAllow,
		Syscalls: []goseccomp.SyscallGroup{
			{Action: goseccomp.ActionKillProcess, Names: []string{"no_such_syscall_xyz"}},
		},
	}); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("CompilePolicy(unknown syscall) = %v, want error with Try hint", err)
	}

	raw := []bpf.RawInstruction{
		{Op: 0x20, Jt: 0, Jf: 0, K: 4},
		{Op: 0x06, Jt: 0, Jf: 0, K: 0x7fff0000},
	}
	enc := EncodeSockFilters(raw)
	if len(enc) != 16 {
		t.Fatalf("EncodeSockFilters len = %d, want 16", len(enc))
	}
	if gotOp := binary.NativeEndian.Uint16(enc[0:2]); gotOp != 0x20 {
		t.Fatalf("ins[0].Op = 0x%x, want 0x20", gotOp)
	}
	if gotK := binary.NativeEndian.Uint32(enc[12:16]); gotK != 0x7fff0000 {
		t.Fatalf("ins[1].K = 0x%x, want 0x7fff0000", gotK)
	}
}
