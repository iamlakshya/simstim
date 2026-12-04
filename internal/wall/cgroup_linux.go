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
	"time"

	"golang.org/x/sys/unix"
)

const (
	cgroupThawTimeout   = 5 * time.Second
	cgroupRemoveTimeout = 2 * time.Second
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
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\") {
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
// "frozen 1" or ctx expires. On wait failure or cancellation it writes "0"
// back under a bounded cleanup context so the session is not left frozen.
func (c *ChildCgroup) Freeze(ctx context.Context) error {
	if c == nil || c.dir == "" {
		return errors.New("child cgroup is not prepared")
	}
	if err := os.WriteFile(filepath.Join(c.dir, "cgroup.freeze"), []byte("1"), 0o600); err != nil {
		return fmt.Errorf("freeze sandbox cgroup: %w", err)
	}
	if err := c.waitFrozen(ctx, true); err != nil {
		thawCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cgroupThawTimeout)
		defer cancel()
		if thawErr := c.thawContext(thawCtx); thawErr != nil {
			return errors.Join(err, fmt.Errorf("rollback frozen sandbox cgroup: %w", thawErr))
		}
		return err
	}
	return nil
}

// Thaw writes "0" to cgroup.freeze and waits briefly until cgroup.events
// reports "frozen 0".
func (c *ChildCgroup) Thaw() error {
	if c == nil || c.dir == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), cgroupThawTimeout)
	defer cancel()
	return c.thawContext(ctx)
}

func (c *ChildCgroup) thawContext(ctx context.Context) error {
	if err := os.WriteFile(filepath.Join(c.dir, "cgroup.freeze"), []byte("0"), 0o600); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("thaw sandbox cgroup: %w", err)
	}
	return c.waitFrozen(ctx, false)
}

// Remove deletes the empty child cgroup directory, retrying briefly on EBUSY
// while the kernel finishes releasing exiting sandbox tasks from cgroup v2.
func (c *ChildCgroup) Remove() error {
	if c == nil {
		return nil
	}
	c.CloseFD()
	if c.dir == "" {
		return nil
	}
	return removeCgroupDir(c.dir, cgroupRemoveTimeout, os.Remove)
}

func removeCgroupDir(dir string, timeout time.Duration, removeFn func(string) error) error {
	deadline := time.Now().Add(timeout)
	for {
		err := removeFn(dir)
		if err == nil || errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if !errors.Is(err, unix.EBUSY) || !time.Now().Before(deadline) {
			return fmt.Errorf("remove sandbox cgroup: %w", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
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
