package client

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.design/x/clipboard"

	"github.com/iamlakshya/simstim/internal/brand"
)

func TestClipReadersRejectOverlongHexWithoutPanic(t *testing.T) {
	dir := t.TempDir()
	overlong := strings.Repeat("a", 66)

	clipPath := filepath.Join(dir, "paste-guard.json")
	if err := os.WriteFile(clipPath, []byte(`{"writes":[{"sha256":"`+overlong+`","at_ns":1}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readClipFile(clipPath); err == nil {
		t.Fatal("readClipFile accepted 66-char hex hash, want error")
	}

	journalFile := journalPath(clipPath)
	if err := os.WriteFile(journalFile, []byte("c "+overlong+" 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	have := newClipSets()
	if err := readJournal(clipPath, &have); err == nil {
		t.Fatal("readJournal accepted 66-char hex hash, want error")
	}
}

func TestClipJournalAndStateFilesAreBounded(t *testing.T) {
	origClipMax, origJournalMax, origBaseMax, origPause := maxClipFileBytes, maxClipJournalBytes, maxBaselineBytes, clipPauseSave
	t.Cleanup(func() {
		maxClipFileBytes, maxClipJournalBytes, maxBaselineBytes, clipPauseSave = origClipMax, origJournalMax, origBaseMax, origPause
	})
	clipPauseSave = true
	maxClipFileBytes = 64
	maxClipJournalBytes = 120
	maxBaselineBytes = 64

	dir := t.TempDir()
	p := filepath.Join(dir, "paste-guard.json")

	// Oversize paste-guard.json fails closed.
	if err := os.WriteFile(p, []byte(strings.Repeat("x", 80)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readClipFile(p); err == nil {
		t.Fatal("readClipFile accepted oversize file")
	}

	// Damaged paste-guard.json prevents merges, yet journal growth stops at maxClipJournalBytes
	// and drops fail closed.
	if err := os.WriteFile(p, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := newClipMemory(p, time.Now)
	ctx := context.Background()
	var appendErr error
	for i := range 5 {
		sum := sha256.Sum256([]byte{byte(i)})
		if err := m.add(ctx, false, sum); err != nil {
			appendErr = err
			break
		}
	}
	if appendErr == nil {
		t.Fatal("appendJournal grew past maxClipJournalBytes without error")
	}
	fi, err := os.Stat(journalPath(p))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() > maxClipJournalBytes {
		t.Fatalf("journal size = %d, exceeds cap %d", fi.Size(), maxClipJournalBytes)
	}
	if why, _ := m.check(ctx, [][32]byte{sha256.Sum256([]byte("other"))}, nil); why == "" {
		t.Fatal("check allowed drop despite damaged/saturated paste guard")
	}

	// Oversize journal fails closed on readJournal.
	if err := os.WriteFile(journalPath(p), []byte(strings.Repeat("a", int(maxClipJournalBytes)+10)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	have := newClipSets()
	if err := readJournal(p, &have); err == nil {
		t.Fatal("readJournal accepted oversize journal")
	}

	// Non-regular file (directory) is rejected.
	dirAsClip := filepath.Join(dir, "as-dir")
	if err := os.Mkdir(dirAsClip, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := readClipFile(dirAsClip); err == nil {
		t.Fatal("readClipFile accepted directory")
	}

	// Oversize baseline JSON is rejected.
	st := NewStore(Roots{StateDir: filepath.Join(dir, "state")})
	bp := st.BaselinePath("box")
	if err := os.MkdirAll(filepath.Dir(bp), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bp, []byte(strings.Repeat(" ", 80)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.LoadBaseline("box"); err == nil {
		t.Fatal("LoadBaseline accepted oversize file")
	}
}

func TestRunBoundedToolCapsStdoutAndClipboardUsesStoreEnv(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	// Output under limit succeeds; output over limit is rejected.
	if out, ok := runBoundedTool(context.Background(), 10, []string{"/bin/sh", "-c", "printf '12345'"}); !ok || string(out) != "12345" {
		t.Fatalf("runBoundedTool(under limit) = (%q, %v), want (12345, true)", out, ok)
	}
	if out, ok := runBoundedTool(context.Background(), 10, []string{"/bin/sh", "-c", "printf '0123456789EXTRA'"}); ok {
		t.Fatalf("runBoundedTool(over limit) = (%q, true), want false", out)
	}

	// Clipboard test file overrides respect the Store attached via WithStore.
	dir := t.TempDir()
	imgPath := filepath.Join(dir, "clip.png")
	wantPNG := []byte("\x89PNG\r\n\x1a\npayload")
	if err := os.WriteFile(imgPath, wantPNG, 0o600); err != nil {
		t.Fatal(err)
	}
	txtPath := filepath.Join(dir, "clip.txt")
	if err := os.WriteFile(txtPath, []byte("/tmp/a.txt"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := NewStore(Roots{
		LookupEnv: func(k string) (string, bool) {
			switch k {
			case brand.Env("TEST_CLIPBOARD_IMAGE"):
				return imgPath, true
			case brand.Env("TEST_CLIPBOARD_TEXT"):
				return txtPath, true
			default:
				return "", false
			}
		},
	})
	ctx := WithStore(context.Background(), st)
	if got := ClipboardImage(ctx); string(got) != string(wantPNG) {
		t.Fatalf("ClipboardImage(WithStore) = %q, want %q", got, wantPNG)
	}
	if got := clipboardTexts(ctx); len(got) != 1 || got[0] != "/tmp/a.txt" {
		t.Fatalf("clipboardTexts(WithStore) = %q, want [/tmp/a.txt]", got)
	}
}

func makePNGHeader(w, h uint32) []byte {
	b := make([]byte, 33)
	copy(b[:8], pngSignature)
	binary.BigEndian.PutUint32(b[8:12], 13) // IHDR length
	copy(b[12:16], "IHDR")
	binary.BigEndian.PutUint32(b[16:20], w)
	binary.BigEndian.PutUint32(b[20:24], h)
	b[24] = 8 // bit depth
	b[25] = 2 // RGB
	return b
}

func TestAppendJournalConcurrentWritersNeverExceedCap(t *testing.T) {
	origMax := maxClipJournalBytes
	t.Cleanup(func() { maxClipJournalBytes = origMax })
	maxClipJournalBytes = 160

	for round := range 10 {
		dir := t.TempDir()
		p := filepath.Join(dir, "paste-guard.json")
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range 4 {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				<-start
				var w clipWrites
				sum := sha256.Sum256([]byte{byte(round), byte(id)})
				w.board = [][32]byte{sum}
				_ = appendJournal(context.Background(), p, time.Unix(1000, int64(id)), &w)
			}(i)
		}
		close(start)
		wg.Wait()

		fi, err := os.Stat(journalPath(p))
		if err != nil {
			t.Fatalf("round %d: stat journal: %v", round, err)
		}
		if fi.Size() > maxClipJournalBytes {
			t.Fatalf("round %d: journal size = %d, exceeds cap %d", round, fi.Size(), maxClipJournalBytes)
		}
		have := newClipSets()
		if err := readJournal(p, &have); err != nil {
			t.Fatalf("round %d: readJournal failed on bounded journal (%d bytes): %v", round, fi.Size(), err)
		}
	}
}

func TestClipboardBoundsCancellationDimensionsAndNoFallbackOnOverflow(t *testing.T) {
	t.Run("runBoundedTool stops streaming overflow and honours cancel", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX shell test")
		}
		start := time.Now()
		res := runBoundedToolResult(context.Background(), 128, []string{"/bin/sh", "-c", "while true; do printf '0123456789abcdef'; done"})
		if !res.ran || !res.tooLarge || res.ok {
			t.Fatalf("streaming overflow res = %+v, want ran=true tooLarge=true ok=false", res)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("streaming overflow took %v, expected immediate stop", elapsed)
		}

		cctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		start = time.Now()
		res = runBoundedToolResult(cctx, 128, []string{"/bin/sh", "-c", "sleep 30"})
		if res.ok {
			t.Fatalf("cancelled command unexpectedly succeeded: %+v", res)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("cancelled command took %v, expected prompt cancellation", elapsed)
		}
	})

	t.Run("rejects PNG images exceeding dimension or pixel caps", func(t *testing.T) {
		dir := t.TempDir()
		goodPath := filepath.Join(dir, "good.png")
		widePath := filepath.Join(dir, "wide.png")
		hugePixelsPath := filepath.Join(dir, "pixels.png")
		goodPNG := makePNGHeader(100, 100)
		if err := os.WriteFile(goodPath, goodPNG, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(widePath, makePNGHeader(20000, 10), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(hugePixelsPath, makePNGHeader(10000, 10000), 0o600); err != nil {
			t.Fatal(err)
		}

		mkCtx := func(p string) context.Context {
			return WithStore(context.Background(), NewStore(Roots{
				LookupEnv: func(k string) (string, bool) {
					if k == brand.Env("TEST_CLIPBOARD_IMAGE") {
						return p, true
					}
					return "", false
				},
			}))
		}
		if got := ClipboardImage(mkCtx(goodPath)); string(got) != string(goodPNG) {
			t.Fatalf("ClipboardImage(100x100) = %d bytes, want %d", len(got), len(goodPNG))
		}
		if got := ClipboardImage(mkCtx(widePath)); got != nil {
			t.Fatalf("ClipboardImage(20000x10) = %d bytes, want nil", len(got))
		}
		if got := ClipboardImage(mkCtx(hugePixelsPath)); got != nil {
			t.Fatalf("ClipboardImage(10000x10000) = %d bytes, want nil", len(got))
		}
	})

	t.Run("tool overflow does not fall back to unbounded library backend", func(t *testing.T) {
		origRun, origGOOS, origLib := clipRunTool, clipGOOS, clipReadLib
		t.Cleanup(func() { clipRunTool, clipGOOS, clipReadLib = origRun, origGOOS, origLib })

		libCalls := 0
		clipReadLib = func(context.Context, clipboard.Format, ...clipboard.Option) ([]byte, error) {
			libCalls++
			return []byte("should not run"), nil
		}
		clipRunTool = func(context.Context, int, []string) boundedToolResult {
			return boundedToolResult{ran: true, tooLarge: true}
		}
		ctx := WithStore(context.Background(), NewStore(Roots{
			LookupEnv: func(string) (string, bool) { return "", false },
		}))
		for _, goos := range []string{"darwin", "linux"} {
			clipGOOS = func() string { return goos }
			if got := ClipboardImage(ctx); got != nil {
				t.Fatalf("%s ClipboardImage on tool overflow = %d bytes, want nil", goos, len(got))
			}
			if got := clipboardTexts(ctx); len(got) != 0 {
				t.Fatalf("%s clipboardTexts on tool overflow = %q, want empty", goos, got)
			}
		}
		if libCalls != 0 {
			t.Fatalf("clipReadLib called %d times after tool overflow, want 0", libCalls)
		}
	})

	t.Run("readLibraryClipboard cancels promptly and limits stuck reads", func(t *testing.T) {
		unblock := make(chan struct{})
		exited := make(chan struct{})
		t.Cleanup(func() {
			close(unblock)
			<-exited
			// Wait until the single-flight gate is released before later tests run.
			clipLibGate <- struct{}{}
			<-clipLibGate
		})
		var calls atomic.Int32

		ctx1, cancel1 := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel1()
		start := time.Now()
		got, ok := readLibraryClipboard(ctx1, 1024, func(context.Context) ([]byte, error) {
			defer close(exited)
			calls.Add(1)
			<-unblock
			return []byte("late"), nil
		})
		if ok || got != nil {
			t.Fatalf("timed-out readLibraryClipboard = (%q, %v), want (nil, false)", got, ok)
		}
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("timed-out readLibraryClipboard blocked %v", elapsed)
		}

		// While the first backend call is still stuck, a second call must not
		// spawn another backend invocation.
		ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel2()
		if _, ok := readLibraryClipboard(ctx2, 1024, func(context.Context) ([]byte, error) {
			calls.Add(1)
			return []byte("second"), nil
		}); ok {
			t.Fatal("second readLibraryClipboard succeeded while gate was held")
		}
		if gotCalls := calls.Load(); gotCalls != 1 {
			t.Fatalf("backend calls = %d, want 1", gotCalls)
		}
	})
}

func TestWriteClipFileUsesAtomicPrivateWriteAndCreatesParentDir(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "paste-guard.json")
	have := newClipSets()
	sum := sha256.Sum256([]byte("secret-copy"))
	have.board[sum] = time.Unix(1234, 567)

	if err := writeClipFile(path, have); err != nil {
		t.Fatalf("writeClipFile: %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 0600", fi.Mode().Perm())
	}
	loaded, err := readClipFile(path)
	if err != nil {
		t.Fatalf("readClipFile: %v", err)
	}
	if !loaded.has(sum) {
		t.Fatal("loaded clipSets missing written hash")
	}
}
