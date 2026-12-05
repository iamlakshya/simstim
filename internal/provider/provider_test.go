package provider

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestLimitedAndTailBuffers(t *testing.T) {
	lb := NewLimitedBuffer(8)
	if n, err := lb.Write([]byte("12345")); err != nil || n != 5 {
		t.Fatalf("first Write = (%d, %v)", n, err)
	}
	if n, err := lb.Write([]byte("67890")); !errors.Is(err, ErrOutputLimit) || n != 3 {
		t.Fatalf("overflow Write = (%d, %v), want (3, ErrOutputLimit)", n, err)
	}
	if !lb.Overflowed() || lb.String() != "12345678" {
		t.Fatalf("LimitedBuffer = (overflow=%v, %q)", lb.Overflowed(), lb.String())
	}

	tb := NewTailBuffer(8)
	_, _ = tb.Write([]byte("abcdefghij"))
	if got := tb.String(); got != "cdefghij" {
		t.Fatalf("TailBuffer = %q, want cdefghij", got)
	}
}

func TestExecInputBoundsOutputAndWaitDelay(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	origMax := MaxOutputBytes
	MaxOutputBytes = 64
	t.Cleanup(func() { MaxOutputBytes = origMax })

	out, err := Exec(context.Background(), "install", "sh", "-c", "printf '%0128d' 0")
	if !errors.Is(err, ErrOutputLimit) {
		t.Fatalf("Exec overflow err = %v (len=%d), want ErrOutputLimit", err, len(out))
	}
	if len(out) > 64 {
		t.Fatalf("Exec overflow captured %d bytes, want <= 64", len(out))
	}

	// A child that stops writing after overflowing (or ignores SIGPIPE) must be
	// cancelled immediately instead of hanging until the parent ctx expires.
	startOverflow := time.Now()
	out, err = Exec(context.Background(), "install", "sh", "-c", "trap '' PIPE; printf '%0128d' 0; sleep 10")
	if !errors.Is(err, ErrOutputLimit) {
		t.Fatalf("Exec overflow+sleep err = %v (len=%d), want ErrOutputLimit", err, len(out))
	}
	if elapsed := time.Since(startOverflow); elapsed > 5*time.Second {
		t.Fatalf("Exec blocked %v after stdout overflow instead of cancelling child", elapsed)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = Exec(ctx, "install", "sh", "-c", "(sleep 10) & sleep 10")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected cancellation error")
	}
	if elapsed > 6*time.Second {
		t.Fatalf("Exec blocked %v on grandchild holding pipes open", elapsed)
	}
	if !strings.Contains(err.Error(), "deadline exceeded") && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Exec cancelled err = %v, want deadline exceeded", err)
	}
}
