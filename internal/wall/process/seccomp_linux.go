//go:build linux

package process

import (
	"syscall"

	seccomp "github.com/elastic/go-seccomp-bpf"
	"golang.org/x/sys/unix"

	seccompcompile "github.com/iamlakshya/simstim/internal/seccomp"
)

const (
	// cloneNewMask matches every CLONE_NEW* namespace creation flag valid on
	// clone(2). CLONE_NEWTIME (0x80) is omitted because bits 0..7 are CSIGNAL
	// on clone(2); unshare(2) and clone3(2) are blocked unconditionally.
	cloneNewMask uint64 = unix.CLONE_NEWNS |
		unix.CLONE_NEWUTS |
		unix.CLONE_NEWIPC |
		unix.CLONE_NEWUSER |
		unix.CLONE_NEWPID |
		unix.CLONE_NEWNET |
		unix.CLONE_NEWCGROUP

	actionEPERM  = seccomp.ActionErrno | seccomp.Action(syscall.EPERM)
	actionENOSYS = seccomp.ActionErrno | seccomp.Action(syscall.ENOSYS)
)

// SeccompPolicy returns the process-wall seccomp policy of isolation spec 4.1:
// default allow, denying namespace creation, mount syscalls, kernel-surface
// syscalls, non-allowlisted socket families and non-route netlink protocols,
// and returning ENOSYS for clone3 so libc falls back to clone.
func SeccompPolicy() seccomp.Policy {
	return seccomp.Policy{
		DefaultAction: seccomp.ActionAllow,
		Syscalls: []seccomp.SyscallGroup{
			{
				Action: actionENOSYS,
				Names:  []string{"clone3"},
			},
			{
				Action: actionEPERM,
				Names: []string{
					// Namespace creation and switching.
					"unshare",
					"setns",
					// Mount family.
					"mount",
					"umount2",
					"pivot_root",
					"move_mount",
					"open_tree",
					"fsopen",
					"fsmount",
					"fsconfig",
					"fspick",
					"mount_setattr",
					// Dangerous kernel surfaces.
					"keyctl",
					"add_key",
					"request_key",
					"bpf",
					"perf_event_open",
					"userfaultfd",
					"io_uring_setup",
					"io_uring_enter",
					"io_uring_register",
					"kexec_load",
					"kexec_file_load",
					"init_module",
					"finit_module",
					"delete_module",
				},
				NamesWithCondtions: []seccomp.NameWithConditions{
					{
						// Block clone(2) with any CLONE_NEW* flag.
						Name: "clone",
						Conditions: seccomp.ArgumentConditions{
							{Argument: 0, Operation: seccomp.BitsSet, Value: cloneNewMask},
						},
					},
					{
						// Allow only AF_UNIX, AF_INET, AF_INET6 and AF_NETLINK sockets
						// (blocks AF_VSOCK, AF_PACKET, etc.).
						Name: "socket",
						Conditions: seccomp.ArgumentConditions{
							{Argument: 0, Operation: seccomp.NotEqual, Value: unix.AF_UNIX},
							{Argument: 0, Operation: seccomp.NotEqual, Value: unix.AF_INET},
							{Argument: 0, Operation: seccomp.NotEqual, Value: unix.AF_INET6},
							{Argument: 0, Operation: seccomp.NotEqual, Value: unix.AF_NETLINK},
						},
					},
					{
						// Allow only NETLINK_ROUTE (0) on AF_NETLINK so glibc getifaddrs
						// and Node os.networkInterfaces() work, while blocking NETLINK_AUDIT,
						// NETLINK_NETFILTER, NETLINK_KOBJECT_UEVENT and NETLINK_SOCK_DIAG.
						Name: "socket",
						Conditions: seccomp.ArgumentConditions{
							{Argument: 0, Operation: seccomp.Equal, Value: unix.AF_NETLINK},
							{Argument: 2, Operation: seccomp.NotEqual, Value: unix.NETLINK_ROUTE},
						},
					},
				},
			},
		},
	}
}

// SeccompBPF compiles SeccompPolicy() with a strict host-architecture guard
// (killing foreign ABIs such as i386 int 0x80 on x86_64 or 32-bit ARM on
// aarch64) into native-endian struct sock_filter bytes ready for bwrap
// --seccomp <fd>.
func SeccompBPF() ([]byte, error) {
	raw, err := seccompcompile.CompilePolicy(SeccompPolicy())
	if err != nil {
		return nil, err
	}
	return seccompcompile.EncodeSockFilters(raw), nil
}
