//go:build linux

package host

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/pty"
)

const ttyGroupID = 5

// startExecCmd starts an exec.Cmd; tests may replace it to simulate kernel
// CLONE_INTO_CGROUP errors (such as ENOSYS vs EAGAIN) deterministically.
var startExecCmd = func(c *exec.Cmd) error { return c.Start() }

// IsCgroupFDUnsupported reports whether err from cmd.Start indicates that the
// kernel rejected CLONE_INTO_CGROUP as unsupported, rather than refusing the
// fork due to cgroup limits (such as EAGAIN from pids.max) or executable errors.
func IsCgroupFDUnsupported(err error) bool {
	return errors.Is(err, syscall.ENOSYS) ||
		errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.EOPNOTSUPP)
}

// startAgentPTY starts cmd attached to a new PTY. When g specifies an AgentUID
// (microvm UID separation, spec 17.10), the slave PTY is chowned to the agent
// UID and cmd starts directly as that UID/GID with its supplementary groups,
// entering g.agentCgroup atomically via CLONE_INTO_CGROUP when available.
func startAgentPTY(cmd *exec.Cmd, ws *pty.Winsize, g *guestConfig) (*os.File, *exec.Cmd, error) {
	if g == nil || g.agentUID <= 0 {
		ptmx, err := pty.StartWithSize(cmd, ws)
		if err != nil {
			return nil, nil, fmt.Errorf("start pty: %w", err)
		}
		return ptmx, cmd, nil
	}
	cgFD, closeCG := OpenCgroupV2FD(g.agentCgroup)
	defer closeCG()
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:  true,
		Setctty: true,
		Credential: &syscall.Credential{
			Uid:    uint32(g.agentUID), //nolint:gosec // G115: validated positive Linux UID
			Gid:    uint32(g.agentGID), //nolint:gosec // G115: validated positive Linux GID
			Groups: g.agentGroups,
		},
		UseCgroupFD: cgFD >= 0,
		CgroupFD:    cgFD,
	}
	return startPTYWithCredential(cmd, ws, nil)
}

// startSSHExecPTY starts cmd in a PTY while preserving any pre-configured
// SysProcAttr.Credential and UseCgroupFD (for microvm guest exec running as
// user agent inside /sys/fs/cgroup/agent).
func startSSHExecPTY(cmd *exec.Cmd, ws *pty.Winsize, rebuildNoCgroup func() *exec.Cmd) (*os.File, *exec.Cmd, error) {
	if cmd.SysProcAttr == nil || (cmd.SysProcAttr.Credential == nil && !cmd.SysProcAttr.UseCgroupFD) {
		ptmx, err := pty.StartWithSize(cmd, ws)
		if err != nil {
			return nil, nil, fmt.Errorf("start ssh-exec PTY: %w", err)
		}
		return ptmx, cmd, nil
	}
	cmd.SysProcAttr.Setsid = true
	cmd.SysProcAttr.Setctty = true
	return startPTYWithCredential(cmd, ws, rebuildNoCgroup)
}

func startPTYWithCredential(cmd *exec.Cmd, ws *pty.Winsize, rebuildNoCgroup func() *exec.Cmd) (*os.File, *exec.Cmd, error) {
	ptmx, tty, err := pty.Open()
	if err != nil {
		return nil, nil, fmt.Errorf("open pty: %w", err)
	}
	if ws != nil {
		if err := pty.Setsize(ptmx, ws); err != nil {
			_ = tty.Close()
			_ = ptmx.Close()
			return nil, nil, fmt.Errorf("set pty size: %w", err)
		}
	}
	if cmd.SysProcAttr != nil && cmd.SysProcAttr.Credential != nil {
		uid := int(cmd.SysProcAttr.Credential.Uid)
		if err := os.Chown(tty.Name(), uid, ttyGroupID); err != nil {
			_ = tty.Close()
			_ = ptmx.Close()
			return nil, nil, fmt.Errorf("chown pty %s to uid %d: %w", tty.Name(), uid, err)
		}
		//nolint:gosec // G302: slave PTY uses standard 0620 (uid:tty) permissions
		if err := os.Chmod(tty.Name(), 0o620); err != nil {
			_ = tty.Close()
			_ = ptmx.Close()
			return nil, nil, fmt.Errorf("chmod pty %s: %w", tty.Name(), err)
		}
	}
	cmd.Stdin = tty
	cmd.Stdout = tty
	cmd.Stderr = tty
	started := cmd
	if err := startExecCmd(cmd); err != nil {
		if cmd.SysProcAttr != nil && cmd.SysProcAttr.UseCgroupFD && IsCgroupFDUnsupported(err) {
			// Fall back only when the kernel rejects CLONE_INTO_CGROUP as unsupported,
			// never on enforcement errors such as EAGAIN from pids.max.
			retry := preparePTYRetryCmd(cmd, tty, rebuildNoCgroup)
			if rerr := startExecCmd(retry); rerr == nil {
				started = retry
				err = nil
			} else {
				err = rerr
			}
		}
		if err != nil {
			_ = tty.Close()
			_ = ptmx.Close()
			return nil, nil, fmt.Errorf("start command on pty: %w", err)
		}
	}
	_ = tty.Close()
	return ptmx, started, nil
}

func startSSHExecPipe(cmd *exec.Cmd, rebuildNoCgroup func() *exec.Cmd) (*exec.Cmd, io.WriteCloser, io.ReadCloser, io.ReadCloser, error) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	stdin, stdout, stderr, closeChild, err := openExecPipeTriple(cmd)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if err := startExecCmd(cmd); err != nil {
		closeChild()
		_ = stdin.Close()
		_ = stdout.Close()
		_ = stderr.Close()
		if cmd.SysProcAttr.UseCgroupFD && IsCgroupFDUnsupported(err) {
			retry := preparePipeRetryCmd(cmd, rebuildNoCgroup)
			rin, rout, rerrPipe, closeRetryChild, perr := openExecPipeTriple(retry)
			if perr != nil {
				return nil, nil, nil, nil, perr
			}
			if rerr := startExecCmd(retry); rerr != nil {
				closeRetryChild()
				_ = rin.Close()
				_ = rout.Close()
				_ = rerrPipe.Close()
				return nil, nil, nil, nil, fmt.Errorf("start command: %w", rerr)
			}
			closeRetryChild()
			return retry, rin, rout, rerrPipe, nil
		}
		return nil, nil, nil, nil, fmt.Errorf("start command: %w", err)
	}
	closeChild()
	return cmd, stdin, stdout, stderr, nil
}

func preparePTYRetryCmd(orig *exec.Cmd, tty *os.File, rebuildNoCgroup func() *exec.Cmd) *exec.Cmd {
	retry := rebuildOrCloneNoCgroup(orig, rebuildNoCgroup)
	if retry.SysProcAttr == nil {
		retry.SysProcAttr = &syscall.SysProcAttr{}
	}
	retry.SysProcAttr.Setsid = true
	retry.SysProcAttr.Setctty = true
	retry.SysProcAttr.UseCgroupFD = false
	retry.SysProcAttr.CgroupFD = 0
	retry.Stdin = tty
	retry.Stdout = tty
	retry.Stderr = tty
	return retry
}

func preparePipeRetryCmd(orig *exec.Cmd, rebuildNoCgroup func() *exec.Cmd) *exec.Cmd {
	retry := rebuildOrCloneNoCgroup(orig, rebuildNoCgroup)
	if retry.SysProcAttr == nil {
		retry.SysProcAttr = &syscall.SysProcAttr{}
	}
	retry.SysProcAttr.Setpgid = true
	retry.SysProcAttr.UseCgroupFD = false
	retry.SysProcAttr.CgroupFD = 0
	return retry
}

func rebuildOrCloneNoCgroup(orig *exec.Cmd, rebuildNoCgroup func() *exec.Cmd) *exec.Cmd {
	if rebuildNoCgroup != nil {
		return rebuildNoCgroup()
	}
	return rebuildCmdWithoutCgroupFD(orig)
}

func rebuildCmdWithoutCgroupFD(orig *exec.Cmd) *exec.Cmd {
	retry := &exec.Cmd{
		Path:       orig.Path,
		Args:       append([]string(nil), orig.Args...),
		Env:        orig.Env,
		Dir:        orig.Dir,
		ExtraFiles: orig.ExtraFiles,
	}
	if orig.SysProcAttr != nil {
		attr := *orig.SysProcAttr
		attr.UseCgroupFD = false
		attr.CgroupFD = 0
		retry.SysProcAttr = &attr
	}
	return retry
}

// OpenCgroupV2FD opens dir for atomic CLONE_INTO_CGROUP placement when dir
// resides on a real cgroup v2 filesystem, returning (-1, noop) otherwise.
// The returned close function is idempotent.
func OpenCgroupV2FD(dir string) (int, func()) {
	noop := func() {}
	if dir == "" {
		return -1, noop
	}
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil || st.Type != unix.CGROUP2_SUPER_MAGIC {
		return -1, noop
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, noop
	}
	var once sync.Once
	return fd, func() {
		once.Do(func() { _ = unix.Close(fd) })
	}
}

// dropHolderPrivileges permanently drops the holder process from root to the
// dedicated guest holder UID/GID (900:900), clears dumpable and sets
// NoNewPrivs so the agent (uid 1000) cannot ptrace or inspect the holder
// without sudo (isolation spec 17.10).
func dropHolderPrivileges(g *guestConfig) error {
	if g == nil || g.holderUID <= 0 {
		return nil
	}
	if err := unix.Setgroups([]int{g.holderGID}); err != nil {
		return fmt.Errorf("drop holder groups: %w", err)
	}
	if err := unix.Setresgid(g.holderGID, g.holderGID, g.holderGID); err != nil {
		return fmt.Errorf("drop holder gid %d: %w", g.holderGID, err)
	}
	if err := unix.Setresuid(g.holderUID, g.holderUID, g.holderUID); err != nil {
		return fmt.Errorf("drop holder uid %d: %w", g.holderUID, err)
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("clear holder dumpable: %w", err)
	}
	return setHolderNoNewPrivs()
}

// setHolderNoNewPrivs sets PR_SET_NO_NEW_PRIVS on every OS thread in the
// process via AllThreadsSyscall6 (supported in all CGO_ENABLED=0 host helper
// binaries). Under cgo builds (such as `go test -race`), Go's runtime returns
// ENOTSUP from AllThreadsSyscall6, so fall back to unix.Prctl on the caller.
func setHolderNoNewPrivs() error {
	if _, _, errno := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0); errno != 0 {
		if errno == unix.ENOTSUP {
			if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
				return fmt.Errorf("set holder no_new_privs: %w", err)
			}
			return nil
		}
		return fmt.Errorf("set holder no_new_privs: %w", errno)
	}
	return nil
}

// placeGuestAgentInCgroup moves the guest agent process into the agent memory
// cgroup and raises its oom_score_adj while the holder is still root, before
// dropHolderPrivileges runs (isolation spec 20.1).
func placeGuestAgentInCgroup(pid int, g *guestConfig) error {
	if g == nil || pid <= 1 {
		return nil
	}
	if g.agentCgroup != "" {
		//nolint:gosec // G306: cgroup control file
		if err := os.WriteFile(filepath.Join(g.agentCgroup, "cgroup.procs"), []byte(strconv.Itoa(pid)+"\n"), 0o644); err != nil {
			return fmt.Errorf("place guest agent pid %d in cgroup %s: %w", pid, g.agentCgroup, err)
		}
	}
	if g.agentUID > 0 || g.agentCgroup != "" {
		//nolint:gosec // G306: procfs kernel control file
		_ = os.WriteFile(fmt.Sprintf("/proc/%d/oom_score_adj", pid), []byte("500"), 0o644)
	}
	return nil
}

func chownFileForHolder(path string, g *guestConfig) {
	if g == nil || g.holderUID <= 0 {
		return
	}
	_ = os.Chown(path, g.holderUID, g.holderGID)
}

func ensureHolderSocketPerms(sock, hook string, g *guestConfig) error {
	if g == nil || g.holderUID <= 0 {
		return nil
	}
	if err := os.Chown(sock, g.holderUID, g.holderGID); err != nil {
		return fmt.Errorf("chown holder socket: %w", err)
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		return fmt.Errorf("chmod holder socket: %w", err)
	}
	hookGID := g.hookGID
	if hookGID <= 0 {
		hookGID = g.agentGID
	}
	if err := os.Chown(hook, g.holderUID, hookGID); err != nil {
		return fmt.Errorf("chown hook socket: %w", err)
	}
	//nolint:gosec // G302: hook socket must be 0660 (holder:agent) so agent hooks can connect
	if err := os.Chmod(hook, 0o660); err != nil {
		return fmt.Errorf("chmod hook socket: %w", err)
	}
	return nil
}
