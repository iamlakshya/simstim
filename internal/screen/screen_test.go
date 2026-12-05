package screen

import (
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/vt"
)

func TestRenderPlainStripsEscapeAndLinks(t *testing.T) {
	raw := []byte("\x1b[32mhello\x1b[0m \x1b]8;;https://example.invalid\x07world\x1b]8;;\x07\r\nline two   ")
	lines := RenderPlain(raw, 20, 4)
	if len(lines) != 4 {
		t.Fatalf("len(lines) = %d, want 4", len(lines))
	}
	if lines[0] != "hello world" {
		t.Errorf("line 0 = %q, want %q", lines[0], "hello world")
	}
	if lines[1] != "line two" {
		t.Errorf("line 1 = %q, want %q", lines[1], "line two")
	}
	for i, l := range lines {
		if strings.Contains(l, "\x1b") || strings.Contains(l, "example.invalid") {
			t.Errorf("line %d kept escape or link: %q", i, l)
		}
	}
}

func TestRenderPlainHandlesQueriesAndBounds(t *testing.T) {
	raw := []byte("\x1b[6n\x1b[>0qok")
	lines := RenderPlain(raw, 0, 0)
	if len(lines) != 24 {
		t.Fatalf("default rows = %d, want 24", len(lines))
	}
	if lines[0] != "ok" {
		t.Errorf("line 0 = %q, want ok", lines[0])
	}
}

func TestRenderPanicRecoveryDrainsGoroutine(t *testing.T) {
	runtime.GC()
	before := runtime.NumGoroutine()
	for range 20 {
		shot := renderWith([]byte("boom"), 80, 24, func(*vt.Emulator, []byte) (int, error) {
			panic("simulated emulator panic")
		})
		if shot == nil || !shot.Blank {
			t.Fatalf("shot = %+v, want blank shot after panic", shot)
		}
	}
	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	after := runtime.NumGoroutine()
	if after > before+3 {
		t.Fatalf("goroutines grew after recovered panics: before=%d after=%d", before, after)
	}
}
