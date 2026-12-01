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
	killProcessFn       = syscall.Kill
	descendantPIDsFn    = descendantPIDs
	procStateByteFn     = procStateByte
	processStopWaitTime = 2 * time.Second
)

// FreezeProcessTree stops rootPID and every descendant process (across all
// process groups and sessions) using SIGSTOP when cgroup v2 delegation is
// unavailable. It loops until no new unstopped descendants appear, failing
// closed (and thawing any already-stopped processes) if any stop signal fails
// with an error other than ESRCH, if processes do not stop before the deadline,
// or if descendants keep spawning past the pass limit.
func FreezeProcessTree(ctx context.Context, rootPID int) ([]int, error) {
	if rootPID <= 0 {
		return nil, errors.New("no sandbox process to freeze")
	}
	stopped := map[int]bool{}
	stabilized := false
	failWithRollback := func(err error) ([]int, error) {
		if thawErr := ThawProcessTree(rootPID, mapKeys(stopped)); thawErr != nil {
			return nil, errors.Join(err, thawErr)
		}
		return nil, err
	}
	for range 8 {
		pids := descendantPIDsFn(rootPID)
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
	if rootPID > 0 {
		for _, pid := range descendantPIDsFn(rootPID) {
			seen[pid] = true
		}
	}
	pids := mapKeys(seen)
	slices.Sort(pids)
	var errs []error
	for _, pid := range pids {
		err := killProcessFn(pid, syscall.SIGCONT)
		if err != nil && !errors.Is(err, syscall.ESRCH) {
			errs = append(errs, fmt.Errorf("thaw sandbox process %d: %w", pid, err))
		}
	}
	return errors.Join(errs...)
}

func descendantPIDs(rootPID int) []int {
	if rootPID <= 0 {
		return nil
	}
	children := map[int][]int{}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return []int{rootPID}
	}
	rootAlive := false
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		if pid == rootPID {
			rootAlive = true
		}
		_, ppid, ok := parseProcStat(pid)
		if !ok {
			continue
		}
		children[ppid] = append(children[ppid], pid)
	}
	if !rootAlive {
		return nil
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
	return out
}

func procStateByte(pid int) (byte, bool) {
	state, _, ok := parseProcStat(pid)
	return state, ok
}

// parseProcStat reads /proc/<pid>/stat once and extracts the single-byte
// process state and parent PID after the closing ')' of the comm field.
func parseProcStat(pid int) (state byte, ppid int, ok bool) {
	b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, 0, false
	}
	s := string(b)
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 || idx+2 >= len(s) {
		return 0, 0, false
	}
	fields := strings.Fields(s[idx+2:])
	if len(fields) < 2 || len(fields[0]) == 0 {
		return 0, 0, false
	}
	ppid, err = strconv.Atoi(fields[1])
	if err != nil {
		return 0, 0, false
	}
	return fields[0][0], ppid, true
}

func waitPIDsStopped(ctx context.Context, pids []int) error {
	deadline := time.Now().Add(processStopWaitTime)
	for {
		allStopped := true
		for _, pid := range pids {
			st, ok := procStateByteFn(pid)
			if !ok {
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
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Millisecond):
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
