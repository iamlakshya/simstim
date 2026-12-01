//go:build linux

package process

import (
	"encoding/binary"
	"syscall"
	"testing"

	seccomp "github.com/elastic/go-seccomp-bpf"
	"github.com/elastic/go-seccomp-bpf/arch"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

func decodeSockFilters(t *testing.T, raw []byte) []bpf.Instruction {
	t.Helper()
	if len(raw) == 0 || len(raw)%8 != 0 {
		t.Fatalf("invalid sock_filter byte length %d", len(raw))
	}
	insts := make([]bpf.Instruction, 0, len(raw)/8)
	for i := 0; i < len(raw); i += 8 {
		ri := bpf.RawInstruction{
			Op: binary.NativeEndian.Uint16(raw[i : i+2]),
			Jt: raw[i+2],
			Jf: raw[i+3],
			K:  binary.NativeEndian.Uint32(raw[i+4 : i+8]),
		}
		insts = append(insts, ri.Disassemble())
	}
	return insts
}

func makeSeccompData(archID uint32, nr int32, args [6]uint64) []byte {
	// golang.org/x/net/bpf.VM evaluates LoadAbsolute in network byte order
	// (big-endian per 32-bit word), with arg low word at +0 and high word at +4.
	buf := make([]byte, 64)
	binary.BigEndian.PutUint32(buf[0:4], uint32(nr))
	binary.BigEndian.PutUint32(buf[4:8], archID)
	for i, a := range args {
		off := 16 + i*8
		binary.BigEndian.PutUint32(buf[off:off+4], uint32(a))
		binary.BigEndian.PutUint32(buf[off+4:off+8], uint32(a>>32))
	}
	return buf
}

func TestSeccompBPFEvaluation(t *testing.T) {
	info, err := arch.GetInfo("")
	if err != nil {
		t.Fatalf("arch.GetInfo: %v", err)
	}
	raw, err := SeccompBPF()
	if err != nil {
		t.Fatalf("SeccompBPF: %v", err)
	}
	vm, err := bpf.NewVM(decodeSockFilters(t, raw))
	if err != nil {
		t.Fatalf("bpf.NewVM: %v", err)
	}

	allow := int(seccomp.ActionAllow)
	eperm := int(seccomp.ActionErrno | seccomp.Action(syscall.EPERM))
	enosys := int(seccomp.ActionErrno | seccomp.Action(syscall.ENOSYS))
	kill := int(seccomp.ActionKillProcess)

	cases := []struct {
		name   string
		archID uint32
		nr     int32
		args   [6]uint64
		want   int
	}{
		{
			name:   "foreign ABI killed",
			archID: uint32(info.ID) ^ 1,
			nr:     unix.SYS_GETPID,
			want:   kill,
		},
		{
			name:   "clone3 returns ENOSYS",
			archID: uint32(info.ID),
			nr:     unix.SYS_CLONE3,
			want:   enosys,
		},
		{
			name:   "benign clone with flags equal to SYS_SOCKET allowed (no accumulator clobber)",
			archID: uint32(info.ID),
			nr:     unix.SYS_CLONE,
			args:   [6]uint64{unix.SYS_SOCKET, 0, 0, 0, 0, 0},
			want:   allow,
		},
		{
			name:   "clone with CSIGNAL bit 0x80 (CLONE_NEWTIME overlap) allowed",
			archID: uint32(info.ID),
			nr:     unix.SYS_CLONE,
			args:   [6]uint64{unix.CLONE_NEWTIME, 0, 0, 0, 0, 0},
			want:   allow,
		},
		{
			name:   "clone with CLONE_NEWUSER denied",
			archID: uint32(info.ID),
			nr:     unix.SYS_CLONE,
			args:   [6]uint64{unix.CLONE_NEWUSER | uint64(unix.SIGCHLD), 0, 0, 0, 0, 0},
			want:   eperm,
		},
		{
			name:   "clone with bare CLONE_NEWUSER denied",
			archID: uint32(info.ID),
			nr:     unix.SYS_CLONE,
			args:   [6]uint64{unix.CLONE_NEWUSER, 0, 0, 0, 0, 0},
			want:   eperm,
		},
		{
			name:   "socket AF_UNIX allowed",
			archID: uint32(info.ID),
			nr:     unix.SYS_SOCKET,
			args:   [6]uint64{unix.AF_UNIX, unix.SOCK_STREAM, 0},
			want:   allow,
		},
		{
			name:   "socket AF_VSOCK denied",
			archID: uint32(info.ID),
			nr:     unix.SYS_SOCKET,
			args:   [6]uint64{unix.AF_VSOCK, unix.SOCK_STREAM, 0},
			want:   eperm,
		},
		{
			name:   "socket AF_NETLINK SOCK_DGRAM NETLINK_ROUTE allowed",
			archID: uint32(info.ID),
			nr:     unix.SYS_SOCKET,
			args:   [6]uint64{unix.AF_NETLINK, unix.SOCK_DGRAM, unix.NETLINK_ROUTE},
			want:   allow,
		},
		{
			name:   "socket AF_NETLINK SOCK_RAW NETLINK_ROUTE allowed",
			archID: uint32(info.ID),
			nr:     unix.SYS_SOCKET,
			args:   [6]uint64{unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_ROUTE},
			want:   allow,
		},
		{
			name:   "socket AF_NETLINK NETLINK_AUDIT denied",
			archID: uint32(info.ID),
			nr:     unix.SYS_SOCKET,
			args:   [6]uint64{unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_AUDIT},
			want:   eperm,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := vm.Run(makeSeccompData(tc.archID, tc.nr, tc.args))
			if err != nil {
				t.Fatalf("vm.Run: %v", err)
			}
			if got != tc.want {
				t.Errorf("BPF verdict = 0x%x, want 0x%x", got, tc.want)
			}
		})
	}
}
