package procrun

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/wall"
)

func TestProcessGuardReapsAndBlocksPostExitSignals(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux waitid/reap test")
	}
	cmd := exec.Command("/bin/sh", "-c", "exit 7")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}
	var g ProcessGuard
	g.SetPID(cmd.Process.Pid)
	if g.PID() != cmd.Process.Pid {
		t.Fatalf("PID() = %d, want %d", g.PID(), cmd.Process.Pid)
	}
	err := g.Reap(cmd)
	ex := ExitFrom(err)
	if ex.Code != 7 {
		t.Fatalf("ExitFrom = %+v, want code 7", ex)
	}
	if g.PID() != 0 {
		t.Fatalf("PID() after Reap = %d, want 0", g.PID())
	}
	called := false
	ran, werr := g.WithLivePID(nil, func(int) error {
		called = true
		return nil
	})
	if ran || called || werr != nil {
		t.Fatalf("post-reap WithLivePID = (ran=%v, called=%v, err=%v), want all false/nil", ran, called, werr)
	}
}

func TestBoundedBufferRetainsPrefix(t *testing.T) {
	b := NewBoundedBuffer(5)
	if n, err := b.Write([]byte("abcdef")); n != 6 || err != nil {
		t.Fatalf("Write = (%d, %v), want (6, nil)", n, err)
	}
	if n, err := b.Write([]byte("xyz")); n != 3 || err != nil {
		t.Fatalf("second Write = (%d, %v), want (3, nil)", n, err)
	}
	if got := b.String(); got != "abcde" {
		t.Fatalf("String() = %q, want %q", got, "abcde")
	}
}

func TestWriteAndReadJSONAtomic(t *testing.T) {
	dir := t.TempDir()
	type payload struct {
		Name string `json:"name"`
		N    int    `json:"n"`
	}
	want := payload{Name: "alpha", N: 42}
	if err := wall.WriteJSONAtomic(filepath.Join(dir, "spec.json"), want, 0o600); err != nil {
		t.Fatalf("WriteJSONAtomic: %v", err)
	}
	var got payload
	if err := ReadJSON(dir, "spec.json", &got); err != nil {
		t.Fatalf("ReadJSON: %v", err)
	}
	if got != want {
		t.Fatalf("ReadJSON = %+v, want %+v", got, want)
	}
}

func TestPublishDirAtomicReplacesAndRollsBack(t *testing.T) {
	tmp := t.TempDir()
	dest := filepath.Join(tmp, "dest")
	if err := os.MkdirAll(dest, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dest, "marker"), []byte("old"), 0o444); err != nil {
		t.Fatal(err)
	}

	// Failure when stage does not exist must restore previous dest intact.
	if err := PublishDirAtomic(filepath.Join(tmp, "missing-stage"), dest); err == nil {
		t.Fatal("PublishDirAtomic with missing stage = nil, want error")
	}
	gotOld, err := os.ReadFile(filepath.Join(dest, "marker"))
	if err != nil || string(gotOld) != "old" {
		t.Fatalf("previous dest lost after failed publish: data=%q err=%v", gotOld, err)
	}

	// Normal publish atomically swaps stage into dest over read-only files.
	stage := filepath.Join(tmp, "stage")
	if err := os.MkdirAll(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "marker"), []byte("new"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := PublishDirAtomic(stage, dest); err != nil {
		t.Fatalf("PublishDirAtomic: %v", err)
	}
	gotNew, err := os.ReadFile(filepath.Join(dest, "marker"))
	if err != nil || string(gotNew) != "new" {
		t.Fatalf("published dest = %q, err=%v; want \"new\"", gotNew, err)
	}
}

func TestRunCmdCapsOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	out, err := RunCmd(context.Background(), "/bin/sh", "-c", "dd if=/dev/zero bs=1024 count=200 2>/dev/null | tr '\\0' 'x'")
	if err != nil {
		t.Fatalf("RunCmd: %v", err)
	}
	if len(out) != defaultRunCmdOutputLimit {
		t.Fatalf("RunCmd output len = %d, want capped %d", len(out), defaultRunCmdOutputLimit)
	}
}

func TestRunCmdIODoesNotHangOnDescendant(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell process-group test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	out := NewBoundedBuffer(1024)
	errBuf := NewBoundedBuffer(1024)
	start := time.Now()
	err := RunCmdIO(ctx, out, errBuf, "/bin/sh", "-c", "sleep 5 & sleep 5")
	if err == nil {
		t.Fatal("RunCmdIO returned nil, want timeout error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("RunCmdIO waited %v past 150ms timeout due to background descendant", elapsed)
	}
}
