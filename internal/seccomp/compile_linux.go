//go:build linux

package seccomp

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"syscall"

	goseccomp "github.com/elastic/go-seccomp-bpf"
	"github.com/elastic/go-seccomp-bpf/arch"
	"golang.org/x/net/bpf"
)

// seccompArchOffset is offsetof(struct seccomp_data, arch).
const seccompArchOffset = 4

// CompilePolicy compiles pol with a strict host-architecture guard that kills
// foreign ABIs (such as i386 int 0x80 on amd64 or 32-bit ARM on arm64).
// Each unconditional syscall list and each individual conditional rule is
// assembled as its own stage so seccomp_data.nr is reloaded before every
// conditional check, working around go-seccomp-bpf v1.6.0 failing to reload
// BPF accumulator A after evaluating argument conditions.
func CompilePolicy(pol goseccomp.Policy) ([]bpf.RawInstruction, error) {
	info, err := arch.GetInfo("")
	if err != nil {
		return nil, seccompHintWrap("seccomp: detect host architecture", err, "Run on Linux amd64 or arm64.")
	}

	insts := []bpf.Instruction{
		bpf.LoadAbsolute{Off: seccompArchOffset, Size: 4},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: uint32(info.ID), SkipTrue: 1},
		bpf.RetConstant{Val: uint32(goseccomp.ActionKillProcess)},
	}

	var stages []goseccomp.SyscallGroup
	for _, grp := range pol.Syscalls {
		if len(grp.Names) > 0 {
			stages = append(stages, goseccomp.SyscallGroup{
				Action: grp.Action,
				Names:  grp.Names,
			})
		}
		for _, nwc := range grp.NamesWithCondtions {
			stages = append(stages, goseccomp.SyscallGroup{
				Action:             grp.Action,
				NamesWithCondtions: []goseccomp.NameWithConditions{nwc},
			})
		}
	}

	if err := pol.Validate(); err != nil {
		return nil, seccompHintWrap("seccomp: validate policy", err, "Check the host architecture and seccomp rules.")
	}
	wantAction := pol.DefaultAction
	if wantAction == goseccomp.ActionErrno {
		// go-seccomp-bpf's Program.Ret normalises bare ActionErrno to EPERM.
		wantAction |= goseccomp.Action(syscall.EPERM)
	}
	wantDefault := bpf.RetConstant{Val: uint32(wantAction)}
	for _, grp := range stages {
		stage := goseccomp.Policy{
			DefaultAction: pol.DefaultAction,
			Syscalls:      []goseccomp.SyscallGroup{grp},
		}
		stageInsts, serr := stage.Assemble()
		if serr != nil {
			return nil, seccompHintWrap("seccomp: assemble policy", serr, "Check the host architecture and seccomp rules.")
		}
		if len(stageInsts) == 0 || stageInsts[len(stageInsts)-1] != wantDefault {
			return nil, seccompHintError("seccomp: unexpected assembled policy terminator", "Check the go-seccomp-bpf version.")
		}
		// Strip the stage's trailing default return so fall-through and
		// non-match jumps land directly on the next stage, which reloads
		// seccomp_data.nr into accumulator A.
		insts = append(insts, stageInsts[:len(stageInsts)-1]...)
	}
	insts = append(insts, wantDefault)

	raw, err := bpf.Assemble(insts)
	if err != nil {
		return nil, seccompHintWrap("seccomp: assemble BPF", err, "Report this bug with the host architecture.")
	}
	return raw, nil
}

func seccompHintError(msg, hint string) error {
	return fmt.Errorf("%s. Try: %s", strings.TrimSuffix(msg, "."), hint)
}

func seccompHintWrap(msg string, err error, hint string) error {
	return fmt.Errorf("%s: %w. Try: %s", strings.TrimSuffix(msg, "."), err, hint)
}

// EncodeSockFilters serialises raw BPF instructions as native-endian Linux
// struct sock_filter records (8 bytes each: u16 code, u8 jt, u8 jf, u32 k).
func EncodeSockFilters(raw []bpf.RawInstruction) []byte {
	var buf bytes.Buffer
	buf.Grow(len(raw) * 8)
	for _, ins := range raw {
		_ = binary.Write(&buf, binary.NativeEndian, ins.Op)
		buf.WriteByte(ins.Jt)
		buf.WriteByte(ins.Jf)
		_ = binary.Write(&buf, binary.NativeEndian, ins.K)
	}
	return buf.Bytes()
}
