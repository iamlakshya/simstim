package host

import (
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// peerOf reads the process at the other end of conn, a Unix socket. The
// kernel records the peer's credentials when it calls connect, so a later
// change of the peer's own does not count (unix(7)). Where the kernel has
// SO_PEERPIDFD (Linux 6.5), the peer also comes with a pidfd: it refers to
// that one process, and never to another that reuses its pid.
func peerOf(conn net.Conn) (peer, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return peer{}, errors.New("not a Unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return peer{}, fmt.Errorf("read the peer of a session socket: %w", err)
	}
	var cred *unix.Ucred
	var credErr error
	pidfd := -1
	err = raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if credErr != nil {
			return
		}
		n, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PEERPIDFD)
		switch use, refuse := pidfdAnswer(err); {
		case use:
			pidfd = n
		case refuse:
			credErr = fmt.Errorf("the peer's pidfd: %w", err)
		}
	})
	if err == nil {
		err = credErr
	}
	if err != nil {
		if pidfd >= 0 {
			_ = unix.Close(pidfd)
		}
		return peer{}, fmt.Errorf("read the peer of a session socket: %w", err)
	}
	p := peer{pid: int(cred.Pid), uid: int(cred.Uid)}
	if pidfd >= 0 {
		p.alive = func() bool { return pidfdAlive(unix.PidfdSendSignal(pidfd, 0, nil, 0)) }
		p.sameFD = func(initFD int) bool { return samePidfdInode(initFD, pidfd) }
		p.done = func() { _ = unix.Close(pidfd) }
	}
	return p, nil
}

func closeFD(fd int) { _ = unix.Close(fd) }

// pidfdStillAlive reports whether the process pinned by fd has not exited.
// A Linux pidfd becomes readable (POLLIN) as soon as its target exits — even
// while still an unreaped zombie — and pidfd_send_signal returns ESRCH once
// reaped, even if another live process has recycled the same PID number.
func pidfdStillAlive(fd int) bool {
	if fd < 0 || fd > math.MaxInt32 {
		return false
	}
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		n, err := unix.Poll(fds, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return false
		}
		if n > 0 && fds[0].Revents&(unix.POLLIN|unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
			return false
		}
		break
	}
	return pidfdAlive(unix.PidfdSendSignal(fd, 0, nil, 0))
}

// samePidfdInode reports whether two Linux pidfds reference the same backing
// inode. On Linux 6.9+ (pidfs) each struct pid has a distinct inode, so two
// pidfds match only for the exact same process; on Linux 6.5–6.8
// (anon_inodefs) all pidfds share the anon_inode singleton, so the check still
// succeeds for the same process while rejecting non-pidfd descriptors.
func samePidfdInode(fdA, fdB int) bool {
	if fdA < 0 || fdB < 0 {
		return false
	}
	var stA, stB unix.Stat_t
	if err := unix.Fstat(fdA, &stA); err != nil {
		return false
	}
	if err := unix.Fstat(fdB, &stB); err != nil {
		return false
	}
	return stA.Dev == stB.Dev && stA.Ino == stB.Ino
}

// pidfdInfoPID reads the host-namespace Pid field from /proc/self/fdinfo/<fd>.
func pidfdInfoPID(fd int) (int, bool) {
	b, err := os.ReadFile(filepath.Join(procRoot, "self", "fdinfo", strconv.Itoa(fd)))
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		rest, ok := strings.CutPrefix(line, "Pid:")
		if !ok {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(rest))
		if err != nil || pid <= 0 {
			return 0, false
		}
		return pid, true
	}
	return 0, false
}

func newFDInitPin(fd, pid int) *initPin {
	return &initPin{
		pid:     pid,
		fd:      fd,
		aliveFn: func() bool { return pidfdStillAlive(fd) },
		closeFn: func() { _ = unix.Close(fd) },
	}
}

// pinFromInheritedPidfd validates fd (inherited from wall-init) as a live
// Linux pidfd for wantPID, marks it close-on-exec so the agent child never
// inherits it, and returns an initPin owning fd. On failure it closes fd.
func pinFromInheritedPidfd(fd, wantPID int) (*initPin, error) {
	syscall.CloseOnExec(fd)
	if wantPID <= 0 {
		_ = unix.Close(fd)
		return nil, errors.New("guest init PID is missing. Try: restart the session")
	}
	pid, ok := pidfdInfoPID(fd)
	if !ok || pid != wantPID || !pidfdStillAlive(fd) {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("inherited guest init pidfd does not match live init PID %d. Try: restart the session", wantPID)
	}
	return newFDInitPin(fd, wantPID), nil
}

// openInitPidfd opens a pidfd pinning this holder's live parent wall-init when
// no inherited pidfd was supplied, failing closed on kernels without pidfd_open
// or if the parent has already exited or changed.
func openInitPidfd(initPID int) (*initPin, error) {
	if initPID <= 0 {
		return nil, errors.New("guest init PID is missing. Try: restart the session")
	}
	if os.Getppid() != initPID {
		return nil, fmt.Errorf("guest init PID %d is not this holder's live parent. Try: restart the session", initPID)
	}
	fd, err := unix.PidfdOpen(initPID, 0)
	if err != nil {
		return nil, fmt.Errorf("open pidfd for guest init %d: %w. Try: run on Linux 5.3 or later with pidfd support", initPID, err)
	}
	if os.Getppid() != initPID || !pidfdStillAlive(fd) {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("guest init %d exited while pinning its pidfd. Try: restart the session", initPID)
	}
	return newFDInitPin(fd, initPID), nil
}
