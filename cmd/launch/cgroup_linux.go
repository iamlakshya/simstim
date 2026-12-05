//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/brand"
)

const maxCgroupControlBytes = 1 << 20

var errCgroupIdentityMismatch = errors.New("previous slot cgroup inode changed (replaced path is not evidence of closure)")

// openVerifiedCgroupDir opens cgroupPath with O_DIRECTORY|O_NOFOLLOW and
// verifies its fstat (dev, ino) and root ownership (when running as root) on
// the opened descriptor so subsequent reads/writes use dirfd operations with no TOCTOU.
func openVerifiedCgroupDir(cgroupPath string, wantDev, wantIno uint64) (*os.File, uint64, uint64, error) {
	f, err := os.OpenFile(filepath.Clean(cgroupPath), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0) //nolint:gosec // G703: cgroupPath comes from root-owned launcher state
	if err != nil {
		return nil, 0, 0, fmt.Errorf("open cgroup %s: %w", cgroupPath, err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, 0, fmt.Errorf("stat cgroup %s: %w", cgroupPath, err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		_ = f.Close()
		return nil, 0, 0, fmt.Errorf("stat cgroup %s: missing unix stat", cgroupPath)
	}
	if os.Geteuid() == 0 && st.Uid != 0 {
		_ = f.Close()
		return nil, 0, 0, fmt.Errorf("slot cgroup %s is owned by uid %d, not root", cgroupPath, st.Uid)
	}
	if (wantDev != 0 && st.Dev != wantDev) || (wantIno != 0 && st.Ino != wantIno) {
		_ = f.Close()
		return nil, 0, 0, errCgroupIdentityMismatch
	}
	return f, st.Dev, st.Ino, nil
}

func readCgroupFileAt(dirFD int, name string) ([]byte, error) {
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", name, err)
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxCgroupControlBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	if len(raw) > maxCgroupControlBytes {
		return nil, fmt.Errorf("%s exceeds %d-byte limit", name, maxCgroupControlBytes)
	}
	return raw, nil
}

func writeCgroupFileAt(dirFD int, name string, data []byte) error {
	fd, err := unix.Openat(dirFD, name, unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", name, err)
	}
	f := os.NewFile(uintptr(fd), name)
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil {
		return fmt.Errorf("write %s: %w", name, werr)
	}
	if cerr != nil {
		return fmt.Errorf("close %s: %w", name, cerr)
	}
	return nil
}

func (o osRuntimeOps) EnsureSubCgroup(slotName, sessionID string) (string, uint64, uint64, error) {
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", 0, 0, fmt.Errorf("read /proc/self/cgroup: %w", err)
	}
	var rel string
	for _, line := range strings.Split(string(raw), "\n") {
		if after, ok := strings.CutPrefix(strings.TrimSpace(line), "0::"); ok {
			rel = strings.TrimSpace(after)
			break
		}
	}
	if rel == "" || strings.Contains(rel, "..") {
		return "", 0, 0, errors.New("cgroup v2 unified hierarchy path not found in /proc/self/cgroup")
	}
	parent := filepath.Join("/sys/fs/cgroup", filepath.Clean("/"+rel))
	sub := filepath.Join(parent, brand.Name+"-"+slotName+"-"+sessionID+"-"+randomHex8())
	if err := os.Mkdir(sub, 0o750); err != nil { //nolint:gosec // G703: cgroup path built from /proc/self/cgroup + validated IDs
		return "", 0, 0, fmt.Errorf("create slot sub-cgroup %s: %w", sub, err)
	}
	df, dev, ino, err := openVerifiedCgroupDir(sub, 0, 0)
	if err != nil {
		return "", 0, 0, fmt.Errorf("verify slot sub-cgroup %s: %w", sub, err)
	}
	_ = df.Close()
	return sub, dev, ino, nil
}

func (o osRuntimeOps) CheckCgroupVacancy(cgroupPath string, wantDev, wantIno uint64) (bool, string) {
	if cgroupPath == "" {
		return true, ""
	}
	df, _, _, err := openVerifiedCgroupDir(cgroupPath, wantDev, wantIno)
	if err != nil {
		switch {
		case errors.Is(err, os.ErrNotExist):
			return false, "previous slot cgroup is missing"
		case errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENOTDIR):
			return false, "previous slot cgroup path is not a directory"
		case errors.Is(err, errCgroupIdentityMismatch):
			return false, errCgroupIdentityMismatch.Error()
		default:
			return false, err.Error()
		}
	}
	defer df.Close()
	dirFD := int(df.Fd())

	pop, perr := cgroupPopulatedAt(dirFD)
	if perr != nil {
		return false, perr.Error()
	}
	if pop {
		_ = writeCgroupFileAt(dirFD, "cgroup.kill", []byte("1"))
		deadline := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(deadline) {
			pop, perr = cgroupPopulatedAt(dirFD)
			if perr != nil {
				return false, perr.Error()
			}
			if !pop {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		pop, perr = cgroupPopulatedAt(dirFD)
		if perr != nil {
			return false, perr.Error()
		}
		if pop {
			return false, "previous slot cgroup still has live processes"
		}
	}
	return true, ""
}

func (o osRuntimeOps) RemoveCgroup(cgroupPath string, wantDev, wantIno uint64) error {
	if cgroupPath == "" {
		return nil
	}
	clean := filepath.Clean(cgroupPath)
	parent, err := os.OpenFile(filepath.Dir(clean), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("open cgroup parent %s: %w", filepath.Dir(clean), err)
	}
	defer parent.Close()
	base := filepath.Base(clean)
	cfd, err := unix.Openat(int(parent.Fd()), base, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		return fmt.Errorf("open cgroup %s: %w", clean, err)
	}
	var st unix.Stat_t
	ferr := unix.Fstat(cfd, &st)
	_ = unix.Close(cfd)
	if ferr != nil {
		return fmt.Errorf("stat cgroup %s: %w", clean, ferr)
	}
	if os.Geteuid() == 0 && st.Uid != 0 {
		return fmt.Errorf("refused removing cgroup %s owned by uid %d, not root", clean, st.Uid)
	}
	if (wantDev != 0 && st.Dev != wantDev) || (wantIno != 0 && st.Ino != wantIno) {
		return errCgroupIdentityMismatch
	}
	if err := unix.Unlinkat(int(parent.Fd()), base, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, syscall.ENOENT) {
		return fmt.Errorf("remove cgroup %s: %w", clean, err)
	}
	return nil
}

func cgroupPopulatedAt(dirFD int) (bool, error) {
	procsRaw, err := readCgroupFileAt(dirFD, "cgroup.procs")
	if err != nil {
		return true, fmt.Errorf("cannot verify cgroup vacancy (cgroup.procs): %w", err)
	}
	if len(bytes.TrimSpace(procsRaw)) > 0 {
		return true, nil
	}
	eventsRaw, err := readCgroupFileAt(dirFD, "cgroup.events")
	if err != nil {
		return true, fmt.Errorf("cannot verify cgroup vacancy (cgroup.events): %w", err)
	}
	sawPopulatedZero := false
	for _, line := range strings.Split(string(eventsRaw), "\n") {
		switch strings.TrimSpace(line) {
		case "populated 1":
			return true, nil
		case "populated 0":
			sawPopulatedZero = true
		}
	}
	if !sawPopulatedZero {
		return true, errors.New("cannot verify cgroup vacancy: cgroup.events missing populated 0")
	}
	return false, nil
}

// KillSlotProcesses kills every process of slot uid/gid. It writes cgroup.kill
// first through a verified cgroup dirfd when cgroupPath matches (dev, ino),
// then invokes a child dropped to the slot's uid/gid calling `kill -s KILL -- -1`
// (isolation spec 21.9, matching Nix's killUser) with a pidfd-verified fallback
// when killAll fails or processes survive, and verifies via /proc that zero
// processes of uid remain.
func (o osRuntimeOps) KillSlotProcesses(slotName string, uid, gid int, cgroupPath string, cgroupDev, cgroupIno uint64) error {
	if uid <= 0 || gid <= 0 {
		return fmt.Errorf("refused killing uid=%d gid=%d for %s", uid, gid, slotName)
	}
	uid32, err := toUint32ID(uid)
	if err != nil || uid32 == 0 {
		return fmt.Errorf("refused invalid uid %d for %s", uid, slotName)
	}
	gid32, err := toUint32ID(gid)
	if err != nil || gid32 == 0 {
		return fmt.Errorf("refused invalid gid %d for %s", gid, slotName)
	}
	if cgroupPath != "" {
		if df, _, _, cerr := openVerifiedCgroupDir(cgroupPath, cgroupDev, cgroupIno); cerr == nil {
			_ = writeCgroupFileAt(int(df.Fd()), "cgroup.kill", []byte("1"))
			_ = df.Close()
		}
	}

	killBin, killBinErr := findTrustedSystemBinary("kill", []string{"/usr/bin/kill", "/bin/kill"})
	var killAll func() error
	if killBinErr == nil && os.Geteuid() == 0 {
		killAll = func() error { return runSlotKillAll(killBin, uid32, gid32) }
	}
	return killSlotProcessesLoop(slotName, uid, os.Getpid(), killAll, killPIDVerifiedUID, findPIDsByUID, time.Sleep)
}

func killSlotProcessesLoop(
	slotName string, uid, selfPID int,
	killAll func() error,
	killOne func(pid, wantUID int),
	findPIDs func(wantUID, skipPID int) ([]int, error),
	sleep func(time.Duration),
) error {
	for attempt := range 20 {
		pids, serr := findPIDs(uid, selfPID)
		if serr != nil {
			sleep(25 * time.Millisecond)
			continue
		}
		if len(pids) == 0 {
			return nil
		}
		needFallback := killAll == nil || attempt > 0
		if killAll != nil {
			if kerr := killAll(); kerr != nil {
				needFallback = true
			}
		}
		if needFallback {
			for _, pid := range pids {
				killOne(pid, uid)
			}
		}
		sleep(25 * time.Millisecond)
	}
	rem, serr := findPIDs(uid, selfPID)
	if serr != nil {
		return fmt.Errorf("verify slot %s vacancy: %w", slotName, serr)
	}
	if len(rem) > 0 {
		return fmt.Errorf("a process of %s still runs", slotName)
	}
	return nil
}

func runSlotKillAll(killBin string, uid32, gid32 uint32) error {
	if uid32 == 0 || gid32 == 0 {
		return errors.New("refused killing uid/gid 0")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, killBin, "-s", "KILL", "--", "-1")
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid: true,
		Credential: &syscall.Credential{
			Uid:         uid32,
			Gid:         gid32,
			NoSetGroups: true,
		},
	}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("run %s as uid %d: %w", killBin, uid32, err)
	}
	return nil
}

// killPIDVerifiedUID opens a pidfd for pid, re-verifies /proc/<pid>/status
// still belongs to wantUID after opening the pidfd (eliminating PID-reuse
// races), and sends SIGKILL via pidfd_send_signal.
func killPIDVerifiedUID(pid, wantUID int) {
	pfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return
	}
	defer func() { _ = unix.Close(pfd) }()
	match, err := pidMatchesUID(pid, wantUID)
	if err != nil || !match {
		return
	}
	_ = unix.PidfdSendSignal(pfd, syscall.SIGKILL, nil, 0)
}

func pidMatchesUID(pid, wantUID int) (bool, error) {
	return pidMatchesUIDInProc("/proc", pid, wantUID)
}

func pidMatchesUIDInProc(procRoot string, pid, wantUID int) (bool, error) {
	raw, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "status"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			return false, nil
		}
		return false, fmt.Errorf("read pid %d status: %w", pid, err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if after, ok := strings.CutPrefix(line, "Uid:"); ok {
			for _, field := range strings.Fields(after) {
				if v, perr := strconv.Atoi(field); perr == nil && v == wantUID {
					return true, nil
				}
			}
			return false, nil
		}
	}
	return false, nil
}

func findPIDsByUID(wantUID, skipPID int) ([]int, error) {
	return findPIDsByUIDInProc("/proc", wantUID, skipPID)
}

func findPIDsByUIDInProc(procRoot string, wantUID, skipPID int) ([]int, error) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", procRoot, err)
	}
	var out []int
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 || pid == skipPID {
			continue
		}
		match, err := pidMatchesUIDInProc(procRoot, pid, wantUID)
		if err != nil {
			return nil, err
		}
		if match {
			out = append(out, pid)
		}
	}
	return out, nil
}
