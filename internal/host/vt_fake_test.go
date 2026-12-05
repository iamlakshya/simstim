package host

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// These tests run the Go side of the shadow terminal against a fake child,
// a shell script, so they need no Zig. The fake writes the frames it is
// given first, then echoes every frame it reads, so each request is answered
// with its own payload, and keeps a copy of its input in a log.

// fakeVT writes the fake child and returns its path and its input log.
func fakeVT(t *testing.T, first ...[]byte) (path, log string) {
	t.Helper()
	dir := t.TempDir()
	path, log = filepath.Join(dir, "fake-vt"), filepath.Join(dir, "input")
	var pre strings.Builder
	for _, f := range first {
		for _, b := range f {
			fmt.Fprintf(&pre, "\\%03o", b)
		}
	}
	script := "#!/bin/sh\necho \"fake shadow terminal $*\" >&2\nprintf '" + pre.String() + "'\nexec tee -a " + log + "\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path, log
}

// frames decodes a log of frames.
func frames(t *testing.T, b []byte) []string {
	t.Helper()
	var out []string
	for len(b) > 0 {
		if len(b) < 5 {
			t.Fatalf("a torn frame header: %q", b)
		}
		n := int(binary.LittleEndian.Uint32(b[1:5]))
		if len(b) < 5+n {
			t.Fatalf("a torn frame: %q", b)
		}
		out = append(out, fmt.Sprintf("%c%q", b[0], b[5:5+n]))
		b = b[5+n:]
	}
	return out
}

// childFrames waits until the child's input log holds n frames.
func childFrames(t *testing.T, log string, n int) []string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		b, _ := os.ReadFile(log)
		if f := frames(t, b); len(f) >= n || time.Now().After(deadline) {
			return f
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestVTFramesWithAFakeChild(t *testing.T) {
	bell := encodedVTFrame(t, vtFrameEvent, []byte(`{"type":"bell","value":-1}`))
	reply := encodedVTFrame(t, vtFrameWrite, []byte("\x1b[?62;22c"))
	path, log := fakeVT(t, bell, reply)
	var mu sync.Mutex
	var events []VTEvent
	var writes []string
	var logs lineLog
	v, err := StartVT(VTOptions{
		Path: path, Cols: 100, Rows: 30, Scrollback: 500,
		OnEvent: func(e VTEvent) { mu.Lock(); events = append(events, e); mu.Unlock() },
		OnWrite: func(p []byte) { mu.Lock(); writes = append(writes, string(p)); mu.Unlock() },
		Log:     logs.logger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	v.Feed(0, []byte("hello"))
	v.Feed(5, nil)
	v.Resize(120, 40, 960, 640)
	v.Resize(0, 40, 0, 0) // ignored
	v.AnswerQueries(true)
	if err := v.SetProfile(VTProfile{XTVersion: "test 1.0"}); err != nil {
		t.Fatal(err)
	}
	if err := v.sync(); err != nil {
		t.Fatal(err)
	}
	snap, upTo, err := v.Snapshot(90, 20, 50, 5*time.Second)
	if err != nil || upTo != 5 {
		t.Fatalf("snapshot = %q, %d, %v", snap, upTo, err)
	}
	// The fake echoes the request: cols, rows and the scrollback lines.
	if want := []byte{90, 0, 20, 0, 50, 0, 0, 0}; !bytes.Equal(snap, want) {
		t.Errorf("snapshot request = %v, want %v", snap, want)
	}
	if _, _, err := v.Snapshot(0, 20, 50, time.Second); err == nil {
		t.Error("a snapshot of no size worked")
	}
	if d, err := v.dump(7, 5*time.Second); err != nil || !bytes.Equal(d, []byte{7, 0, 0, 0}) {
		t.Errorf("dump = %v, %v", d, err)
	}

	want := []string{
		`R"d\x00\x1e\x00\x00\x00\x00\x00"`, // 100 by 30, first
		`Q"\x00"`,                          // no answers yet
		`D"hello"`,
		`R"x\x00(\x00\xc0\x03\x80\x02"`, // 120 by 40, 960 by 640 pixels
		`Q"\x01"`,
		`P"{\"xtversion\":\"test 1.0\"}"`,
		`Y""`,
		`S"Z\x00\x14\x002\x00\x00\x00"`,
		`T"\a\x00\x00\x00"`,
	}
	if got := childFrames(t, log, len(want)); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("the child got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	waitUntil(t, func() bool { return logs.has("fake shadow terminal") })
	mu.Lock()
	defer mu.Unlock()
	if len(events) != 1 || events[0].Type != "bell" || len(writes) != 1 || writes[0] != "\x1b[?62;22c" {
		t.Errorf("events %+v, writes %q", events, writes)
	}
	if lines := logs.get(); len(lines) == 0 || !strings.Contains(lines[0], `msg="shadow terminal stderr" line="fake shadow terminal --cols 100 --rows 30 --scrollback 500"`) {
		t.Errorf("logs = %q", lines)
	}
}

func TestVTRestartsWithBackoff(t *testing.T) {
	old := vtBackoff
	vtBackoff = []time.Duration{10 * time.Millisecond, 20 * time.Millisecond, 40 * time.Millisecond}
	t.Cleanup(func() { vtBackoff = old })
	path, log := fakeVT(t)
	var mu sync.Mutex
	hist := []byte("history")
	var logs lineLog
	v, err := StartVT(VTOptions{
		Path:    path,
		History: func() ([]byte, int64) { mu.Lock(); defer mu.Unlock(); return bytes.Clone(hist), 10 },
		Log:     logs.logger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	if err := v.sync(); err != nil {
		t.Fatal(err)
	}
	pid := func() int {
		v.mu.Lock()
		defer v.mu.Unlock()
		if v.child == nil {
			return 0
		}
		return v.child.cmd.Process.Pid
	}
	first := pid()
	// tee may echo a frame, which ends sync, before it appends it to the
	// log: wait for the first child's three frames before it is killed.
	childFrames(t, log, 3)
	// The child crashes; output that arrives meanwhile is not lost.
	if err := syscall.Kill(first, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	hist = append(hist, " more"...)
	mu.Unlock()
	v.Feed(17, []byte(" more"))
	deadline := time.Now().Add(5 * time.Second)
	for p := pid(); p == 0 || p == first; p = pid() {
		if time.Now().After(deadline) {
			t.Fatal("the shadow terminal was not restarted")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := v.sync(); err != nil {
		t.Fatal(err)
	}
	if !logs.has(`msg="shadow terminal stopped, restarting it"`, "wait=10ms") {
		t.Errorf("logs = %q", logs.get())
	}
	got := strings.Join(childFrames(t, log, 8), " ")
	if strings.Count(got, `D"history"`) != 1 || !strings.Contains(got, `D"history more"`) {
		t.Errorf("the new child was not fed the history: %s", got)
	}
	// It cannot start again: each try waits longer, until it is closed.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	_ = syscall.Kill(pid(), syscall.SIGKILL)
	waitUntil(t, func() bool { return logs.has(`msg="shadow terminal did not start, trying again"`, "wait=40ms") })
	if _, _, err := v.Snapshot(80, 24, 0, time.Second); err == nil {
		t.Error("a snapshot worked with no shadow terminal")
	}
	v.Feed(22, []byte("x")) // dropped, without a child
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	v.Feed(23, []byte("y"))
}

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestVTLogWriter(t *testing.T) {
	var logs lineLog
	w := &vtLogWriter{log: logs.logger()}
	_, _ = w.Write([]byte("one\ntw"))
	_, _ = w.Write([]byte("o\n"))
	_, _ = w.Write(bytes.Repeat([]byte("x"), 5000))
	got := logs.get()
	if len(got) != 3 || !strings.HasSuffix(got[0], `msg="shadow terminal stderr" line=one`) ||
		!strings.HasSuffix(got[1], " line=two") || !strings.HasSuffix(got[2], " line="+strings.Repeat("x", 5000)) {
		t.Errorf("logged %d lines: %.80q", len(got), got)
	}
}

// lineLog keeps the lines that a logger writes, for tests.
type lineLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *lineLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, strings.TrimSuffix(string(p), "\n"))
	return len(p), nil
}

// logger returns a logger that writes its lines to l, as the holder's does.
func (l *lineLog) logger() *slog.Logger { return newHolderLog(l, nil) }

func (l *lineLog) get() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.lines...)
}

// has reports whether one line holds all the parts.
func (l *lineLog) has(parts ...string) bool {
	for _, line := range l.get() {
		all := true
		for _, p := range parts {
			all = all && strings.Contains(line, p)
		}
		if all {
			return true
		}
	}
	return false
}

// The vt tests run only a shadow terminal built from the pinned commit.
// These find the pin, and the commit that a binary says it is built from.
func TestVTBinaryCommit(t *testing.T) {
	dir, err := filepath.Abs(filepath.Join("..", "..", "vt"))
	if err != nil {
		t.Fatal(err)
	}
	pin, err := vtPinnedCommit(dir)
	if err != nil || len(pin) != 40 {
		t.Fatalf("pin = %q, %v; want a full commit hash", pin, err)
	}
	if _, err := vtPinnedCommit(t.TempDir()); err == nil {
		t.Error("a folder with no build.zig.zon has a pin")
	}
	bin := filepath.Join(t.TempDir(), "shadow-vt")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho '0.1.0 ghostty "+pin+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := vtCommitOf(bin); got != pin {
		t.Errorf("commit = %q, want %q", got, pin)
	}
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := vtCommitOf(bin); got == pin || !strings.Contains(got, "unknown") {
		t.Errorf("a binary that fails has the commit %q", got)
	}
}

func TestVTRejectsOversizedAndUnknownChildFrames(t *testing.T) {
	old := vtBackoff
	vtBackoff = []time.Duration{5 * time.Second}
	t.Cleanup(func() { vtBackoff = old })

	cases := []struct {
		name    string
		hdr     [5]byte
		wantLog string
	}{
		{
			name:    "oversized length",
			hdr:     [5]byte{vtFrameSnapshot, 0xff, 0xff, 0xff, 0x7f}, // ~2 GiB
			wantLog: "oversized frame",
		},
		{
			name:    "unknown frame kind",
			hdr:     [5]byte{'Z', 0x00, 0x00, 0x00, 0x00},
			wantLog: "unknown frame type",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "bad-vt")
			var pre strings.Builder
			for _, b := range tc.hdr {
				fmt.Fprintf(&pre, "\\%03o", b)
			}
			// Startup sends R (13B) + Q (6B) = 19B; wait for byte 20 from v.Feed
			// so v.child is guaranteed installed before the malformed header arrives.
			script := "#!/bin/sh\ndd bs=1 count=20 >/dev/null 2>&1\nprintf '" + pre.String() + "'\nexec sleep 30\n"
			if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			var logs lineLog
			v, err := StartVT(VTOptions{Path: bin, Log: logs.logger()})
			if err != nil {
				t.Fatal(err)
			}
			defer v.Close()
			v.Feed(0, []byte("trigger"))
			waitUntil(t, func() bool { return logs.has(tc.wantLog) })
			if err := v.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
		})
	}
}

func TestVTPendingCapAndChunkingDuringStart(t *testing.T) {
	path, log := fakeVT(t)
	var v *VT
	var err error
	histEntered := make(chan struct{})
	histRelease := make(chan struct{})
	startDone := make(chan error, 1)

	v = &VT{
		opt: VTOptions{
			Path: path,
			History: func() ([]byte, int64) {
				close(histEntered)
				<-histRelease
				return []byte("hist"), 0
			},
		},
		log:       (&lineLog{}).logger(),
		maxBehind: 300 << 10,
		done:      make(chan struct{}),
		cols:      80,
		rows:      24,
	}
	go func() { startDone <- v.start() }()

	<-histEntered
	// Feed more than v.maxBehind and larger than vtChunk while collecting.
	v.Feed(4, bytes.Repeat([]byte("a"), 200<<10))
	v.Feed(4+(200<<10), bytes.Repeat([]byte("b"), 280<<10))
	v.mu.Lock()
	pb := v.pendingBytes
	v.mu.Unlock()
	if pb > v.maxBehind {
		t.Fatalf("pendingBytes = %d, exceeds maxBehind %d", pb, v.maxBehind)
	}
	close(histRelease)
	if err = <-startDone; err != nil {
		t.Fatalf("start: %v", err)
	}
	defer v.Close()
	if err := v.sync(); err != nil {
		t.Fatalf("sync: %v", err)
	}
	// Verify every D frame written to the child respects vtChunk.
	deadline := time.Now().Add(5 * time.Second)
	var raw []byte
	for {
		raw, _ = os.ReadFile(log)
		if bytes.Contains(raw, []byte{'Y', 0, 0, 0, 0}) || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	dataFrames := 0
	for len(raw) >= 5 {
		n := int(binary.LittleEndian.Uint32(raw[1:5]))
		if len(raw) < 5+n {
			break
		}
		if raw[0] == vtFrameData {
			dataFrames++
			if n > vtChunk {
				t.Fatalf("received D frame of %d bytes, exceeds vtChunk %d", n, vtChunk)
			}
		}
		raw = raw[5+n:]
	}
	if dataFrames < 3 {
		t.Fatalf("expected hist + chunked pending D frames (>=3), got %d", dataFrames)
	}
}

func TestVTControlQueueBackpressureRestartsStalledChild(t *testing.T) {
	old := vtBackoff
	vtBackoff = []time.Duration{5 * time.Second}
	t.Cleanup(func() { vtBackoff = old })

	dir := t.TempDir()
	bin := filepath.Join(dir, "stalled-vt")
	// Never reads stdin and never writes stdout until killed; exec replaces sh
	// so killing the child immediately closes stdout/stderr.
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var logs lineLog
	v, err := StartVT(VTOptions{Path: bin, Log: logs.logger()})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	// Exhaust the waiter limit on a child that never answers.
	for range vtMaxWaiters {
		_, _, _ = v.request(vtFrameSync, nil, time.Millisecond)
	}
	if _, _, err := v.request(vtFrameSync, nil, 100*time.Millisecond); err == nil {
		t.Fatal("expected ErrVTDown once control waiters saturate")
	}
	waitUntil(t, func() bool { return logs.has("control queue saturated") })
	if err := v.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	t.Run("closes_stdout_without_exiting", func(t *testing.T) {
		oldBackoff := vtBackoff
		oldExitWait := vtExitWait
		vtBackoff = []time.Duration{20 * time.Millisecond}
		vtExitWait = 40 * time.Millisecond
		t.Cleanup(func() {
			vtBackoff = oldBackoff
			vtExitWait = oldExitWait
		})

		subDir := t.TempDir()
		marker := filepath.Join(subDir, "first-run")
		eofBin := filepath.Join(subDir, "eof-vt")
		// Wait for byte 20 from v.Feed so v.child is installed before closing stdout.
		script := "#!/bin/sh\nif [ ! -f " + shellQuote(marker) + " ]; then\n  : > " + shellQuote(marker) + "\n  dd bs=1 count=20 >/dev/null 2>&1\n  exec 1>&-\n  exec sleep 30\nfi\nexec sleep 30\n"
		if err := os.WriteFile(eofBin, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		var subLogs lineLog
		vt, err := StartVT(VTOptions{Path: eofBin, Log: subLogs.logger()})
		if err != nil {
			t.Fatal(err)
		}
		defer vt.Close()

		vt.mu.Lock()
		firstPID := vt.child.cmd.Process.Pid
		vt.mu.Unlock()

		vt.Feed(0, []byte("trigger"))
		waitUntil(t, func() bool {
			vt.mu.Lock()
			defer vt.mu.Unlock()
			return vt.child != nil && vt.child.cmd.Process != nil && vt.child.cmd.Process.Pid != firstPID
		})
		if !subLogs.has("shadow terminal stopped, restarting it") {
			t.Fatal("expected restart log after child closed stdout without exiting")
		}
		if err := vt.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	})
}
