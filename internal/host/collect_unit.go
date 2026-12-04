package host

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// What a bundle takes fresh from a session's systemd unit (decision 0025):
// the unit's state, and the kernel's report of an out-of-memory kill in it.

// unitProps are the properties of a session's unit that a bundle shows:
// its state, its result (oom-kill after a kill), and its memory. They leave
// out the unit's command line and environment.
var unitProps = []string{
	"ActiveState", "SubState", "Result", "ExecMainCode", "ExecMainStatus", "NRestarts",
	"MemoryCurrent", "MemoryPeak", "MemoryHigh", "MemoryMax", "MemorySwapMax", "OOMPolicy",
	"ControlGroup", "ActiveEnterTimestamp", "InactiveEnterTimestamp",
}

// unitState is the state of a session's unit, from `systemctl --user show`,
// and its cgroup's memory.events.
func unitState(ctx context.Context, unit string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	tctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := systemctl(tctx, "show", unit, "-p", strings.Join(unitProps, ","))
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "# systemctl --user show %s\n", unit)
	b.Write(out)
	for _, line := range strings.Split(string(out), "\n") {
		cg, ok := strings.CutPrefix(line, "ControlGroup=")
		if !ok || cg == "" {
			continue
		}
		ev, err := os.ReadFile(filepath.Join(cgroupRoot, cg, "memory.events"))
		if err == nil {
			b.WriteString("\n# memory.events\n")
			b.Write(ev)
		}
	}
	return b.Bytes(), nil
}

// journalGroups are the groups whose members can read the system journal,
// which holds the kernel's messages ([journalctl]).
//
// [journalctl]: https://www.freedesktop.org/software/systemd/man/latest/journalctl.html
var journalGroups = []string{"systemd-journal", "adm", "wheel"}

var (
	journalAccessMu sync.RWMutex
	journalAccessFn = defaultJournalAccess
)

// JournalAccess reports whether this user can read the system journal:
// root, or a member of one of journalGroups.
func JournalAccess() bool {
	journalAccessMu.RLock()
	fn := journalAccessFn
	journalAccessMu.RUnlock()
	return fn()
}

// SetJournalAccessForTest replaces the journal-access probe used by bundle
// collection in tests and returns a cleanup function that restores it.
func SetJournalAccessForTest(fn func() bool) func() {
	journalAccessMu.Lock()
	old := journalAccessFn
	if fn == nil {
		journalAccessFn = defaultJournalAccess
	} else {
		journalAccessFn = fn
	}
	journalAccessMu.Unlock()
	return func() {
		journalAccessMu.Lock()
		journalAccessFn = old
		journalAccessMu.Unlock()
	}
}

func defaultJournalAccess() bool {
	if os.Getuid() == 0 {
		return true
	}
	u, err := user.Current()
	if err != nil {
		return false
	}
	gids, err := u.GroupIds()
	if err != nil {
		return false
	}
	for _, gid := range gids {
		if g, err := user.LookupGroupId(gid); err == nil && slices.Contains(journalGroups, g.Name) {
			return true
		}
	}
	return false
}

// journalMax is the most of the journal that a bundle reads.
const journalMax = 64 << 20

// journal returns the kernel's messages since a time. Tests replace it.
var journal = func(ctx context.Context, since time.Time) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	jctx, jcancel := context.WithCancel(ctx)
	defer jcancel()
	cmd := exec.CommandContext(jctx, "journalctl", "-k", "-q", "--no-pager", "-o", "short-iso",
		"--since", since.Local().Format("2006-01-02 15:04:05"))
	out := newCappedBuffer(journalMax, jcancel)
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 500 * time.Millisecond
	err := cmd.Run()
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	data := out.Bytes()
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("journalctl: %w", ctxErr)
		}
		if len(data) == 0 {
			return nil, fmt.Errorf("journalctl: %w", err)
		}
	}
	return data, nil
}

// kernelReport keeps the lines of the kernel's messages since a session's
// start that name its unit, with the line that names the killed process
// after each oom-kill line. The kernel's report spans more lines, but only
// these name the session.
func kernelReport(ctx context.Context, unit string, since time.Time) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	tctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	all, err := journal(tctx, since)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "# The kernel's messages since %s that name %s\n", since.UTC().Format(time.RFC3339), unit)
	sc := bufio.NewScanner(bytes.NewReader(all))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	after := false
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.Contains(line, unit):
			b.WriteString(line + "\n")
			after = strings.Contains(line, "oom-kill:")
		case after && strings.Contains(line, "Killed process"):
			b.WriteString(line + "\n")
			after = false
		default:
			after = false
		}
	}
	return b.Bytes(), nil
}
