//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/jail"
)

type osRuntimeOps struct{}

func defaultRuntimeOps() runtimeOps { return osRuntimeOps{} }

func (osRuntimeOps) Flock(f *os.File, exclusive, nonBlocking bool) error {
	how := syscall.LOCK_SH
	if exclusive {
		how = syscall.LOCK_EX
	}
	if nonBlocking {
		how |= syscall.LOCK_NB
	}
	for {
		err := syscall.Flock(int(f.Fd()), how)
		if !errors.Is(err, syscall.EINTR) {
			if err != nil {
				return fmt.Errorf("flock: %w", err)
			}
			return nil
		}
	}
}

func (osRuntimeOps) Unlock(f *os.File) error {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		if !errors.Is(err, syscall.EINTR) {
			if err != nil {
				return fmt.Errorf("unlock flock: %w", err)
			}
			return nil
		}
	}
}

func (osRuntimeOps) FileDevIno(fi os.FileInfo) (dev, ino uint64, ok bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, 0, false
	}
	return st.Dev, st.Ino, true
}

func (o osRuntimeOps) StatDevIno(path string) (dev, ino uint64, ok bool) {
	fi, err := os.Lstat(filepath.Clean(path)) //nolint:gosec // G703: path comes from root-owned launcher state
	if err != nil {
		return 0, 0, false
	}
	return o.FileDevIno(fi)
}

func toUint32ID(v int) (uint32, error) {
	if v < 0 || v > math.MaxUint32 {
		return 0, fmt.Errorf("id %d out of uint32 range", v)
	}
	return uint32(v), nil
}

func (osRuntimeOps) LookupSlot(name string) (slotAccount, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return slotAccount{}, fmt.Errorf("slot account %s not found: %w", name, err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil || uid <= 0 {
		return slotAccount{}, fmt.Errorf("invalid uid %q for slot account %s", u.Uid, name)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil || gid <= 0 {
		return slotAccount{}, fmt.Errorf("invalid gid %q for slot account %s", u.Gid, name)
	}
	var groups []uint32
	if kvmGrp, gerr := user.LookupGroup("kvm"); gerr == nil {
		if kgid, perr := strconv.Atoi(kvmGrp.Gid); perr == nil && kgid > 0 {
			if ugid, uerr := toUint32ID(kgid); uerr == nil {
				groups = append(groups, ugid)
			}
		}
	}
	return slotAccount{Name: name, UID: uid, GID: gid, Groups: groups}, nil
}

func (osRuntimeOps) BootID() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (o osRuntimeOps) StartJailedVMM(params vmmLaunchParams, lease *slotLease) (int, error) {
	if lease == nil || lease.file == nil {
		return 0, errors.New("missing slot lease")
	}
	bwrapPath, err := findTrustedSystemBinary("bwrap", []string{"/usr/bin/bwrap", "/bin/bwrap"})
	if err != nil {
		return 0, errors.New("bubblewrap (bwrap) is required for separate accounts (no weaker fallback)")
	}
	spec, cfgJSON, err := buildFixedVMMJail(params)
	if err != nil {
		return 0, err
	}
	if len(cfgJSON) > 0 {
		if err := writeConfigInSessionRoot(params.VMsDir, params.Session, filepath.Base(params.ConfigPath), cfgJSON, params.Slot.UID, params.CallerGID, o); err != nil {
			return 0, err
		}
	}
	bwrapArgs, memf, err := prepareSlotBwrapWithSeccomp(spec)
	if err != nil {
		return 0, err
	}
	defer memf.Close()
	extraFiles := []*os.File{lease.file, memf}

	slotUID32, err := toUint32ID(params.Slot.UID)
	if err != nil {
		return 0, fmt.Errorf("invalid slot uid: %w", err)
	}
	slotGID32, err := toUint32ID(params.Slot.GID)
	if err != nil {
		return 0, fmt.Errorf("invalid slot gid: %w", err)
	}

	logFile, err := openSessionLogInRoot(params.VMsDir, params.Session, params.Slot.UID, params.CallerGID, o)
	if err != nil {
		return 0, err
	}
	defer logFile.Close()

	devNull, err := os.Open(os.DevNull)
	if err != nil {
		return 0, fmt.Errorf("open %s: %w", os.DevNull, err)
	}
	defer devNull.Close()

	cgFile := openCgroupDirFD(params.CgroupPath)
	if cgFile != nil {
		defer cgFile.Close()
	}

	cred := &syscall.Credential{
		Uid:    slotUID32,
		Gid:    slotGID32,
		Groups: params.Slot.Groups,
	}
	pid, err := spawnBwrapInCgroup(bwrapPath, bwrapArgs, devNull, logFile, extraFiles, cred, params.CgroupPath, cgFile)
	if err != nil {
		return 0, err
	}
	// Release parent's handle to the slot lease fd; bwrap's PID-1 init retains
	// the exact same read-only open file description via --sync-fd 3 until the
	// jailed VMM ends.
	if lease.file != nil {
		_ = lease.file.Close()
		lease.file = nil
	}
	return pid, nil
}

func prepareSlotBwrapWithSeccomp(spec jail.Spec) ([]string, *os.File, error) {
	bwrapArgs, err := buildSlotBwrapArgs(spec, 3)
	if err != nil {
		return nil, nil, err
	}
	bpfBytes, serr := jail.SeccompBPF(jail.ProfileVMM, jail.NetNone)
	if serr != nil || len(bpfBytes) == 0 {
		return nil, nil, fmt.Errorf("build vmm seccomp filter: %w", serr)
	}
	memf, merr := memfdCreate("launch-seccomp", bpfBytes)
	if merr != nil {
		return nil, nil, fmt.Errorf("create seccomp memfd: %w", merr)
	}
	// Insert --seccomp 4 right before the first "--".
	inserted := make([]string, 0, len(bwrapArgs)+2)
	insertedSeccomp := false
	for _, tok := range bwrapArgs {
		if tok == "--" && !insertedSeccomp {
			inserted = append(inserted, "--seccomp", "4")
			insertedSeccomp = true
		}
		inserted = append(inserted, tok)
	}
	return inserted, memf, nil
}

func openCgroupDirFD(cgPath string) *os.File {
	if cgPath == "" {
		return nil
	}
	f, err := os.OpenFile(cgPath, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	return f
}

func spawnBwrapInCgroup(
	bwrapPath string, bwrapArgs []string,
	devNull, logFile *os.File, extraFiles []*os.File,
	cred *syscall.Credential, cgPath string, cgFile *os.File,
) (int, error) {
	makeCmd := func(useCgroupFD bool) *exec.Cmd {
		// VMM intentionally outlives the short-lived launcher process.
		c := exec.CommandContext(context.Background(), bwrapPath, bwrapArgs...)
		c.Stdin = devNull
		c.Stdout = logFile
		c.Stderr = logFile
		c.ExtraFiles = extraFiles
		attr := &syscall.SysProcAttr{
			Setsid:     true,
			Credential: cred,
		}
		if useCgroupFD && cgFile != nil {
			attr.UseCgroupFD = true
			attr.CgroupFD = int(cgFile.Fd())
		}
		c.SysProcAttr = attr
		return c
	}

	// Set umask 0007 so VMM sockets inside the 02770 slot:callerGID session
	// directory inherit group read/write for the login user's supervisor
	// (isolation spec 21.9).
	prevUmask := syscall.Umask(0o007)
	cmd := makeCmd(cgFile != nil)
	startErr := cmd.Start()
	usedCgroupFD := cgFile != nil && startErr == nil
	if startErr != nil && cgFile != nil {
		// Retry without CLONE_INTO_CGROUP on kernels older than 5.7, then move
		// the child PID into cgroup.procs immediately.
		cmd = makeCmd(false)
		startErr = cmd.Start()
	}
	syscall.Umask(prevUmask)
	if startErr != nil {
		return 0, fmt.Errorf("start jailed vmm: %w", startErr)
	}
	pid := cmd.Process.Pid
	if cgPath != "" && !usedCgroupFD {
		if werr := os.WriteFile(filepath.Join(cgPath, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0o200); werr != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return 0, fmt.Errorf("place jailed vmm in slot cgroup %s: %w", cgPath, werr)
		}
	}
	_ = cmd.Process.Release()
	return pid, nil
}

func memfdCreate(name string, data []byte) (*os.File, error) {
	fd, err := unix.MemfdCreate(name, unix.MFD_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("memfd_create %s: %w", name, err)
	}
	f := os.NewFile(uintptr(fd), name)
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("write memfd %s: %w", name, err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("seek memfd %s: %w", name, err)
	}
	return f, nil
}

func (osRuntimeOps) ChownFile(f *os.File, uid, gid int) error {
	if os.Geteuid() != 0 {
		return nil
	}
	if err := f.Chown(uid, gid); err != nil {
		return fmt.Errorf("chown file: %w", err)
	}
	return nil
}

func (osRuntimeOps) CloneOrCopy(src, dst *os.File) error {
	if err := unix.IoctlFileClone(int(dst.Fd()), int(src.Fd())); err == nil {
		return nil
	}
	return sparseCopy(src, dst)
}

func (o osRuntimeOps) EnsureDisk(sessRoot *os.Root, stagingDir string, sizeBytes int64, uid, gid int) error {
	return stageAndInstallSessionDisk(sessRoot, stagingDir, sizeBytes, uid, gid, o)
}

func (osRuntimeOps) DirFSync(root *os.Root) {
	if root == nil {
		return
	}
	if df, err := root.Open("."); err == nil {
		_ = df.Sync()
		_ = df.Close()
	}
}
