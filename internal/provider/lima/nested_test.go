package lima

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"
)

// hostAgentLog waits for the host agent's last line only while it can
// still come.
func TestHostAgentLog(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("signal 0 does not tell whether a process runs on Windows")
	}
	oldWait, oldGrace := haWait, haGrace
	t.Cleanup(func() { haWait, haGrace = oldWait, oldGrace })
	haWait, haGrace = 2*time.Second, 300*time.Millisecond

	ctx := context.Background()
	// A process that has ended.
	done := exec.CommandContext(ctx, "true")
	if err := done.Run(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, pid, log string
		least, most    time.Duration
	}{
		{"a fatal line", strconv.Itoa(os.Getpid()), `{"level":"fatal","msg":"x"}` + "\n", 0, 200 * time.Millisecond},
		{"the host agent has ended", strconv.Itoa(done.Process.Pid), `{"level":"info","msg":"x"}` + "\n", 0, 200 * time.Millisecond},
		{"no ha.pid", "", "", 300 * time.Millisecond, time.Second},
		{"the host agent still runs", strconv.Itoa(os.Getpid()), "", 2 * time.Second, 3 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.pid != "" {
				if err := os.WriteFile(filepath.Join(dir, "ha.pid"), []byte(tc.pid+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(dir, "ha.stderr.log"), []byte(tc.log), 0o644); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			if got := hostAgentLog(ctx, dir); got != tc.log {
				t.Errorf("log = %q, want %q", got, tc.log)
			}
			if took := time.Since(start); took < tc.least || took > tc.most {
				t.Errorf("took %v, want %v to %v", took, tc.least, tc.most)
			}
		})
	}
	// A cancel ends the wait at once.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ha.pid"), []byte(strconv.Itoa(os.Getpid())), 0o644); err != nil {
		t.Fatal(err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	start := time.Now()
	hostAgentLog(cctx, dir)
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Errorf("a cancelled wait took %v", took)
	}
}

func TestHostAgentLogReadsBoundedTailAndStopsOnReadError(t *testing.T) {
	dir := t.TempDir()
	// Write a >2x cap log with the fatal nested refusal only in the tail.
	prefix := strings.Repeat("x", int(maxHostAgentLogBytes)*2)
	tail := "\n{\"level\":\"fatal\",\"msg\":\"nested virtualization is not supported on this device\"}\n"
	if err := os.WriteFile(filepath.Join(dir, "ha.stderr.log"), []byte(prefix+tail), 0o600); err != nil {
		t.Fatal(err)
	}
	got := hostAgentLog(context.Background(), dir)
	if int64(len(got)) > maxHostAgentLogBytes {
		t.Fatalf("len(hostAgentLog) = %d, exceeds cap %d", len(got), maxHostAgentLogBytes)
	}
	if !refusal(got) {
		t.Fatalf("hostAgentLog tail missed refusal line: %q", got[max(0, len(got)-120):])
	}

	// A non-ENOENT error (ha.stderr.log is a directory) returns immediately
	// rather than polling for haGrace/haWait.
	errDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(errDir, "ha.stderr.log"), 0o755); err != nil {
		t.Fatal(err)
	}
	origWait, origGrace, origPoll := haWait, haGrace, haPoll
	haWait, haGrace, haPoll = 5*time.Second, 2*time.Second, 10*time.Millisecond
	t.Cleanup(func() { haWait, haGrace, haPoll = origWait, origGrace, origPoll })

	start := time.Now()
	if got := hostAgentLog(context.Background(), errDir); got != "" {
		t.Fatalf("hostAgentLog on unreadable path = %q, want empty", got)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("hostAgentLog polled %v on non-ENOENT read error", elapsed)
	}
}

func TestHaPIDRejectsEmptyOrCorruptPIDAndWaitsGrace(t *testing.T) {
	for _, body := range []string{"", "not-a-pid\n", "0\n", "-5\n"} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "ha.pid"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if pid, ok := haPID(dir); ok || pid != 0 {
			t.Fatalf("haPID(%q) = (%d, %v), want (0, false)", body, pid, ok)
		}
	}

	// Empty ha.pid must fall back to haGrace instead of terminating on the first poll.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ha.pid"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	origWait, origGrace, origPoll := haWait, haGrace, haPoll
	haWait, haGrace, haPoll = 2*time.Second, 150*time.Millisecond, 15*time.Millisecond
	t.Cleanup(func() { haWait, haGrace, haPoll = origWait, origGrace, origPoll })

	start := time.Now()
	_ = hostAgentLog(context.Background(), dir)
	if took := time.Since(start); took < 120*time.Millisecond {
		t.Fatalf("empty ha.pid ended poll in %v, expected >= haGrace", took)
	}
}

func TestAliveReleasesProcessHandle(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux /proc/self/fd pidfd leak check")
	}
	countFDs := func() int {
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatalf("read /proc/self/fd: %v", err)
		}
		return len(entries)
	}
	oldGC := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(oldGC)

	before := countFDs()
	for range 40 {
		if !alive(os.Getpid()) {
			t.Fatal("alive(self) = false, want true")
		}
	}
	after := countFDs()
	if after-before >= 10 {
		t.Fatalf("alive leaked file descriptors: before=%d after=%d (+%d)", before, after, after-before)
	}
}
