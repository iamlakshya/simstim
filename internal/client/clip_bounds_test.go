package client

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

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
