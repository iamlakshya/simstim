//go:build unix

package guest

import (
	"strings"
	"testing"
	"time"
)

func TestLockWallNoneRunDirTimesOutWhenContended(t *testing.T) {
	dir := t.TempDir()
	first, err := lockWallNoneRunDirTimeout(dir, time.Second)
	if err != nil {
		t.Fatalf("first lockWallNoneRunDirTimeout: %v", err)
	}
	defer first.Close()

	start := time.Now()
	second, err := lockWallNoneRunDirTimeout(dir, 100*time.Millisecond)
	elapsed := time.Since(start)
	if err == nil {
		_ = second.Close()
		t.Fatal("contended lockWallNoneRunDirTimeout succeeded, want timeout error")
	}
	if !strings.Contains(err.Error(), "timed out") || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("contended lock error = %q, want timeout with Try: hint", err.Error())
	}
	if elapsed > 2*time.Second {
		t.Fatalf("contended lock took %s, expected prompt timeout", elapsed)
	}

	if err := first.Close(); err != nil {
		t.Fatalf("close first lock: %v", err)
	}
	third, err := lockWallNoneRunDirTimeout(dir, time.Second)
	if err != nil {
		t.Fatalf("lock after release failed: %v", err)
	}
	_ = third.Close()
}
