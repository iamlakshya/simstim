package procrun

import (
	"os/exec"
	"runtime"
	"testing"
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
