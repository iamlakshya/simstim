//go:build linux

package wall

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// ChildCgroup manages one delegated cgroup v2 child directory for a sandbox so
// the supervisor can freeze and thaw every process inside the sandbox without
// freezing itself (isolation spec 6.5).
type ChildCgroup struct {
	dir string
	fd  *os.File
}

// PrepareChildCgroup creates a child cgroup named name under the current
// process's cgroup v2 directory when cgroup v2 delegation allows writing
// cgroup.freeze. It returns (nil, nil) when delegation is unavailable.
func PrepareChildCgroup(name string) (*ChildCgroup, error) {
	if name == "" || strings.ContainsAny(name, "/\\") {
		return nil, fmt.Errorf("invalid child cgroup name %q", name)
	}
	parentDir, ok := selfCgroupV2Dir()
	if !ok {
		return nil, nil
	}
	childDir := filepath.Join(parentDir, name)
	if err := os.Mkdir(childDir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, nil
	}
	return openPreparedChildCgroup(childDir), nil
}

func openPreparedChildCgroup(childDir string) *ChildCgroup {
	freezePath := filepath.Join(childDir, "cgroup.freeze")
	ff, err := os.OpenFile(freezePath, os.O_WRONLY, 0)
	if err != nil {
		_ = os.Remove(childDir)
		return nil
	}
	_ = ff.Close()

	dirFD, err := unix.Open(childDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = os.Remove(childDir)
		return nil
	}
	return &ChildCgroup{
		dir: childDir,
		fd:  os.NewFile(uintptr(dirFD), childDir),
	}
}

// Dir returns the child cgroup directory path on /sys/fs/cgroup.
func (c *ChildCgroup) Dir() string {
	if c == nil {
		return ""
	}
	return c.dir
}

// FD returns the open directory file descriptor suitable for SysProcAttr.CgroupFD,
// or -1 if already closed.
func (c *ChildCgroup) FD() int {
	if c == nil || c.fd == nil {
		return -1
	}
	return int(c.fd.Fd())
}

// CloseFD closes the directory descriptor held for CLONE_INTO_CGROUP.
func (c *ChildCgroup) CloseFD() {
	if c == nil || c.fd == nil {
		return
	}
	_ = c.fd.Close()
	c.fd = nil
}

// AddPID moves pid into the child cgroup via cgroup.procs as a fallback when
// CLONE_INTO_CGROUP is unavailable.
func (c *ChildCgroup) AddPID(pid int) error {
	if c == nil || c.dir == "" || pid <= 0 {
		return errors.New("child cgroup is not prepared")
	}
	if err := os.WriteFile(filepath.Join(c.dir, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0o600); err != nil {
		return fmt.Errorf("add pid to sandbox cgroup: %w", err)
	}
	return nil
}

// Freeze writes "1" to cgroup.freeze and waits until cgroup.events reports
// "frozen 1" or ctx expires.
func (c *ChildCgroup) Freeze(ctx context.Context) error {
	if c == nil || c.dir == "" {
		return errors.New("child cgroup is not prepared")
	}
	if err := os.WriteFile(filepath.Join(c.dir, "cgroup.freeze"), []byte("1"), 0o600); err != nil {
		return fmt.Errorf("freeze sandbox cgroup: %w", err)
	}
	return c.waitFrozen(ctx, true)
}

// Thaw writes "0" to cgroup.freeze and waits briefly until cgroup.events
// reports "frozen 0".
func (c *ChildCgroup) Thaw() error {
	if c == nil || c.dir == "" {
		return nil
	}
	if err := os.WriteFile(filepath.Join(c.dir, "cgroup.freeze"), []byte("0"), 0o600); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("thaw sandbox cgroup: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return c.waitFrozen(ctx, false)
}

// Remove deletes the empty child cgroup directory.
func (c *ChildCgroup) Remove() error {
	if c == nil {
		return nil
	}
	c.CloseFD()
	if c.dir == "" {
		return nil
	}
	if err := os.Remove(c.dir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove sandbox cgroup: %w", err)
	}
	return nil
}

func (c *ChildCgroup) waitFrozen(ctx context.Context, want bool) error {
	wantLine := "frozen 0"
	if want {
		wantLine = "frozen 1"
	}
	eventsPath := filepath.Join(c.dir, "cgroup.events")
	for {
		b, err := os.ReadFile(eventsPath)
		if err != nil {
			if !want && errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("read cgroup.events: %w", err)
		}
		for line := range strings.Lines(string(b)) {
			if strings.TrimSpace(line) == wantLine {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for cgroup %s: %w", wantLine, ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func selfCgroupV2Dir() (string, bool) {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", false
	}
	for line := range strings.Lines(string(b)) {
		line = strings.TrimSpace(line)
		rel, ok := strings.CutPrefix(line, "0::")
		if !ok {
			continue
		}
		rel = strings.TrimPrefix(rel, "/")
		if rel == "" {
			return "", false
		}
		full := filepath.Join("/sys/fs/cgroup", filepath.FromSlash(rel))
		if fi, err := os.Stat(full); err == nil && fi.IsDir() {
			return full, true
		}
	}
	return "", false
}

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
	for range 8 {
		pids := descendantPIDsFn(rootPID)
		if len(pids) == 0 {
			_ = ThawProcessTree(rootPID, mapKeys(stopped))
			return nil, errors.New("sandbox process exited before freeze")
		}
		newlySent, err := stopUnstoppedPIDs(pids, stopped)
		if err != nil {
			_ = ThawProcessTree(rootPID, mapKeys(stopped))
			return nil, err
		}
		if err := waitPIDsStopped(ctx, pids); err != nil {
			_ = ThawProcessTree(rootPID, mapKeys(stopped))
			return nil, err
		}
		if !newlySent {
			stabilized = true
			break
		}
	}
	if !stabilized {
		_ = ThawProcessTree(rootPID, mapKeys(stopped))
		return nil, errors.New("sandbox process tree did not stabilize before freeze")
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
// PID recorded in stopped.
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
	for pid := range seen {
		_ = killProcessFn(pid, syscall.SIGCONT)
	}
	return nil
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
		ppid, ok := procParentPID(pid)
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

func procParentPID(pid int) (int, bool) {
	b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, false
	}
	s := string(b)
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 || idx+2 >= len(s) {
		return 0, false
	}
	fields := strings.Fields(s[idx+2:])
	if len(fields) < 2 {
		return 0, false
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, false
	}
	return ppid, true
}

func procStateByte(pid int) (byte, bool) {
	b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, false
	}
	s := string(b)
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 || idx+2 >= len(s) {
		return 0, false
	}
	fields := strings.Fields(s[idx+2:])
	if len(fields) < 1 || len(fields[0]) == 0 {
		return 0, false
	}
	return fields[0][0], true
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

// ProbeReflink reports whether the filesystem holding dir supports FICLONE
// copy-on-write reflinks. If dir does not exist yet, it checks its parent.
func ProbeReflink(dir string) bool {
	if dir == "" {
		return false
	}
	target := dir
	for {
		if fi, err := os.Stat(target); err == nil && fi.IsDir() {
			break
		}
		parent := filepath.Dir(target)
		if parent == target {
			return false
		}
		target = parent
	}
	src, err := os.CreateTemp(target, ".reflink-src-*")
	if err != nil {
		return false
	}
	srcName := src.Name()
	defer os.Remove(srcName)
	defer src.Close()

	var block [4096]byte
	block[0] = 'r'
	if _, err := src.Write(block[:]); err != nil {
		return false
	}
	dst, err := os.CreateTemp(target, ".reflink-dst-*")
	if err != nil {
		return false
	}
	dstName := dst.Name()
	defer os.Remove(dstName)
	defer dst.Close()

	return unix.IoctlFileClone(int(dst.Fd()), int(src.Fd())) == nil
}
