//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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

func (o osRuntimeOps) EnsureSubCgroup(slotName, sessionID string) (string, uint64, error) {
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", 0, fmt.Errorf("read /proc/self/cgroup: %w", err)
	}
	var rel string
	for _, line := range strings.Split(string(raw), "\n") {
		if after, ok := strings.CutPrefix(strings.TrimSpace(line), "0::"); ok {
			rel = strings.TrimSpace(after)
			break
		}
	}
	if rel == "" || strings.Contains(rel, "..") {
		return "", 0, errors.New("cgroup v2 unified hierarchy path not found in /proc/self/cgroup")
	}
	parent := filepath.Join("/sys/fs/cgroup", filepath.Clean("/"+rel))
	sub := filepath.Join(parent, brand.Name+"-"+slotName+"-"+sessionID+"-"+randomHex8())
	if err := os.Mkdir(sub, 0o750); err != nil { //nolint:gosec // G703: cgroup path built from /proc/self/cgroup + validated IDs
		return "", 0, fmt.Errorf("create slot sub-cgroup %s: %w", sub, err)
	}
	_, ino, ok := o.StatDevIno(sub)
	if !ok {
		_ = os.Remove(sub) //nolint:gosec // G703: cgroup path built from /proc/self/cgroup + validated IDs
		return "", 0, fmt.Errorf("stat slot sub-cgroup %s", sub)
	}
	return sub, ino, nil
}

func (o osRuntimeOps) CheckCgroupVacancy(cgroupPath string, wantIno uint64) (bool, string) {
	if cgroupPath == "" {
		return true, ""
	}
	fi, err := os.Lstat(cgroupPath)
	if err != nil {
		return false, "previous slot cgroup is missing"
	}
	if !fi.IsDir() {
		return false, "previous slot cgroup path is not a directory"
	}
	_, gotIno, ok := o.FileDevIno(fi)
	if !ok || (wantIno != 0 && gotIno != wantIno) {
		return false, "previous slot cgroup inode changed (replaced path is not evidence of closure)"
	}
	pop, perr := cgroupPopulated(cgroupPath)
	if perr != nil {
		return false, perr.Error()
	}
	if pop {
		_ = os.WriteFile(filepath.Join(cgroupPath, "cgroup.kill"), []byte("1"), 0o200)
		deadline := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(deadline) {
			pop, perr = cgroupPopulated(cgroupPath)
			if perr != nil {
				return false, perr.Error()
			}
			if !pop {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		pop, perr = cgroupPopulated(cgroupPath)
		if perr != nil {
			return false, perr.Error()
		}
		if pop {
			return false, "previous slot cgroup still has live processes"
		}
	}
	return true, ""
}

func (o osRuntimeOps) RemoveCgroup(cgroupPath string, wantIno uint64) {
	if cgroupPath == "" {
		return
	}
	_, gotIno, ok := o.StatDevIno(cgroupPath)
	if !ok || (wantIno != 0 && gotIno != wantIno) {
		return
	}
	_ = os.Remove(cgroupPath)
}

func cgroupPopulated(dir string) (bool, error) {
	readAny := false
	var firstErr error
	if raw, err := os.ReadFile(filepath.Join(dir, "cgroup.procs")); err == nil {
		readAny = true
		if len(bytes.TrimSpace(raw)) > 0 {
			return true, nil
		}
	} else {
		firstErr = err
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "cgroup.events")); err == nil {
		readAny = true
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.TrimSpace(line) == "populated 1" {
				return true, nil
			}
		}
	} else if firstErr == nil {
		firstErr = err
	}
	if !readAny {
		return true, fmt.Errorf("cannot verify cgroup vacancy: %w", firstErr)
	}
	return false, nil
}

// KillSlotProcesses kills every process of slot uid/gid. It writes cgroup.kill
// first when cgroupPath matches cgroupIno, then invokes a child dropped to the
// slot's uid/gid calling `kill -s KILL -- -1` (isolation spec 21.9, matching
// Nix's killUser) with a pidfd-verified fallback, and verifies via /proc that
// zero processes of uid remain.
func (o osRuntimeOps) KillSlotProcesses(slotName string, uid, gid int, cgroupPath string, cgroupIno uint64) error {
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
		if _, gotIno, ok := o.StatDevIno(cgroupPath); ok && (cgroupIno == 0 || gotIno == cgroupIno) {
			_ = os.WriteFile(filepath.Join(cgroupPath, "cgroup.kill"), []byte("1"), 0o200)
		}
	}

	killBin, killBinErr := findTrustedSystemBinary("kill", []string{"/usr/bin/kill", "/bin/kill"})
	selfPID := os.Getpid()
	for range 20 {
		pids, serr := findPIDsByUID(uid, selfPID)
		if serr != nil {
			time.Sleep(25 * time.Millisecond)
			continue
		}
		if len(pids) == 0 {
			return nil
		}
		if killBinErr == nil && os.Geteuid() == 0 {
			runSlotKillAll(killBin, uid32, gid32)
		} else {
			for _, pid := range pids {
				killPIDVerifiedUID(pid, uid)
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	rem, serr := findPIDsByUID(uid, selfPID)
	if serr != nil {
		return fmt.Errorf("verify slot %s vacancy: %w", slotName, serr)
	}
	if len(rem) > 0 {
		return fmt.Errorf("a process of %s still runs", slotName)
	}
	return nil
}

func runSlotKillAll(killBin string, uid32, gid32 uint32) {
	if uid32 == 0 || gid32 == 0 {
		return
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
	_ = cmd.Run()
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
