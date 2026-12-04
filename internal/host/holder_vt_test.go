package host

import (
	"path/filepath"
	"runtime"
	"testing"
)

func TestHost2HolderStartVTFailureDoesNotLeakGoroutine(t *testing.T) {
	h := newTestHolder(t, "vtf23456")
	before := runtime.NumGoroutine()
	h.startVTWith(filepath.Join(t.TempDir(), "does-not-exist-vt"))
	if h.vt != nil {
		t.Fatal("h.vt != nil after failed startVTWith")
	}
	if h.life.ptyOutStop != nil {
		t.Fatal("h.life.ptyOutStop set after failed startVTWith")
	}
	runtime.Gosched()
	if after := runtime.NumGoroutine(); after > before+1 {
		t.Fatalf("goroutines grew from %d to %d after failed startVTWith", before, after)
	}
}
