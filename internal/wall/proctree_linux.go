//go:build linux

package wall

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	procDir             = "/proc"
	killProcessFn       = syscall.Kill
	descendantPIDsFn    = descendantPIDs
	procStateByteFn     = procStateByte
	processStopWaitTime = 2 * time.Second
)

// FreezeProcessTree stops rootPID and every descendant process (across all
// process groups and sessions) using SIGSTOP when cgroup v2 delegation is
// unavailable. It loops until no new unstopped descendants appear, failing
// closed (and thawing any already-stopped processes) if /proc enumeration or
// stat inspection fails, if any stop signal fails with an error other than
// ESRCH, if processes do not stop before the deadline, if ctx is cancelled,
// or if descendants keep spawning past the pass limit.
func FreezeProcessTree(ctx context.Context, rootPID int) ([]int, error) {
	if rootPID <= 0 {
		return nil, errors.New("no sandbox process to freeze")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stopped := map[int]bool{}
	stabilized := false
	failWithRollback := func(err error) ([]int, error) {
		if len(stopped) == 0 {
			return nil, err
		}
		if thawErr := ThawProcessTree(rootPID, mapKeys(stopped)); thawErr != nil {
			return nil, errors.Join(err, thawErr)
		}
		return nil, err
	}
	for range 8 {
		if err := ctx.Err(); err != nil {
			return failWithRollback(err)
		}
		pids, err := descendantPIDsFn(rootPID)
		if err != nil {
			return failWithRollback(err)
		}
		if len(pids) == 0 {
			return failWithRollback(errors.New("sandbox process exited before freeze"))
		}
		newlySent, err := stopUnstoppedPIDs(pids, stopped)
		if err != nil {
			return failWithRollback(err)
		}
		if err := waitPIDsStopped(ctx, pids); err != nil {
			return failWithRollback(err)
		}
		if !newlySent {
			stabilized = true
			break
		}
	}
	if !stabilized {
		return failWithRollback(errors.New("sandbox process tree did not stabilize before freeze"))
	}
	return mapKeys(stopped), nil
}

func stopUnstoppedPIDs(pids []int, stopped map[int]bool) (bool, error) {
	newlySent := false
	for _, pid := range pids {
		if stopped[pid] {
			continue
		}
		err := killProcessFn(pid, syscall.SIGSTOP)
		if err == nil {
			stopped[pid] = true
			newlySent = true
			continue
		}
		if !errors.Is(err, syscall.ESRCH) {
			return false, fmt.Errorf("stop sandbox process %d: %w", pid, err)
		}
	}
	return newlySent, nil
}

// ThawProcessTree sends SIGCONT to rootPID, all current descendants, and every
// PID recorded in stopped. Processes that have already disappeared (ESRCH) are
// ignored; any other signalling errors are joined and returned with PID context
// after attempting to resume every remaining PID.
func ThawProcessTree(rootPID int, stopped []int) error {
	seen := map[int]bool{}
	for _, pid := range stopped {
		if pid > 0 {
			seen[pid] = true
		}
	}
	var errs []error
	if rootPID > 0 {
		pids, err := descendantPIDsFn(rootPID)
		if err != nil {
			errs = append(errs, err)
			seen[rootPID] = true
		} else {
			for _, pid := range pids {
				seen[pid] = true
			}
		}
	}
	pids := mapKeys(seen)
	slices.Sort(pids)
	for _, pid := range pids {
		err := killProcessFn(pid, syscall.SIGCONT)
		if err != nil && !errors.Is(err, syscall.ESRCH) {
			errs = append(errs, fmt.Errorf("thaw sandbox process %d: %w", pid, err))
		}
	}
	return errors.Join(errs...)
}

func descendantPIDs(rootPID int) ([]int, error) {
	if rootPID <= 0 {
		return nil, nil
	}
	children := map[int][]int{}
	entries, err := os.ReadDir(procDir)
	if err != nil {
		return nil, fmt.Errorf("enumerate processes in %s: %w", procDir, err)
	}
	rootAlive := false
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		_, ppid, exists, err := parseProcStat(pid)
		if err != nil {
			// On hidepid=1 hosts, unrelated foreign-UID PIDs may deny stat reads.
			if pid != rootPID && errors.Is(err, os.ErrPermission) {
				continue
			}
			return nil, err
		}
		if !exists {
			continue
		}
		if pid == rootPID {
			rootAlive = true
		}
		children[ppid] = append(children[ppid], pid)
	}
	if !rootAlive {
		return nil, nil
	}
	out := []int{rootPID}
	seen := map[int]bool{rootPID: true}
	for i := 0; i < len(out); i++ {
		for _, ch := range children[out[i]] {
			if !seen[ch] {
				seen[ch] = true
				out = append(out, ch)
			}
		}
	}
	return out, nil
}

func procStateByte(pid int) (byte, bool, error) {
	state, _, exists, err := parseProcStat(pid)
	return state, exists, err
}

// parseProcStat reads <procDir>/<pid>/stat once and extracts the single-byte
// process state and parent PID after the closing ')' of the comm field.
// Missing or already-exited processes (ENOENT/ESRCH) return exists=false, err=nil;
// all other read or parse errors are returned explicitly.
func parseProcStat(pid int) (state byte, ppid int, exists bool, err error) {
	statPath := filepath.Join(procDir, strconv.Itoa(pid), "stat")
	b, err := os.ReadFile(statPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			return 0, 0, false, nil
		}
		return 0, 0, false, fmt.Errorf("read %s: %w", statPath, err)
	}
	s := string(b)
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 || idx+2 >= len(s) {
		return 0, 0, false, fmt.Errorf("parse %s: missing comm terminator", statPath)
	}
	fields := strings.Fields(s[idx+2:])
	if len(fields) < 2 || len(fields[0]) == 0 {
		return 0, 0, false, fmt.Errorf("parse %s: missing state or ppid", statPath)
	}
	ppid, err = strconv.Atoi(fields[1])
	if err != nil {
		return 0, 0, false, fmt.Errorf("parse %s ppid: %w", statPath, err)
	}
	return fields[0][0], ppid, true, nil
}

func waitPIDsStopped(ctx context.Context, pids []int) error {
	deadline := time.Now().Add(processStopWaitTime)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		allStopped := true
		for _, pid := range pids {
			st, exists, err := procStateByteFn(pid)
			if err != nil {
				return err
			}
			if !exists {
				continue // process exited
			}
			if st != 'T' && st != 't' && st != 'Z' && st != 'X' {
				allStopped = false
				break
			}
		}
		if allStopped {
			return nil
		}
		if !time.Now().Before(deadline) {
			return errors.New("timed out waiting for sandbox processes to stop")
		}
		timer := time.NewTimer(5 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func mapKeys(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
