//go:build unix

package diag

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestOpenRefusesConcurrentSecondWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trace.jsonl")
	f1, err := Open(path, 200)
	if err != nil {
		t.Fatal(err)
	}
	f2, err := Open(path, 200)
	if !errors.Is(err, ErrFileInUse) {
		if f2 != nil {
			_ = f2.Close()
		}
		_ = f1.Close()
		t.Fatalf("second concurrent Open = %v, want ErrFileInUse", err)
	}
	for i := range 20 {
		f1.Add(Record{T: int64(i + 1), Cat: CatAttach, Ev: "read", N: 1024})
	}
	if err := f1.Close(); err != nil {
		t.Fatal(err)
	}
	// After the first writer closes, a new writer may open and append.
	f3, err := Open(path, 200)
	if err != nil {
		t.Fatalf("Open after Close failed: %v", err)
	}
	if err := f3.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestPruneNeverUnlinksActiveCreatePrivateFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sample.pprof")
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				Prune(dir, 1)
			}
		}
	}()

	var unlinked int
	for range 300 {
		f, err := CreatePrivate(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString("payload-bytes-over-prune-limit"); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		// Give the pruner a chance to race against the open locked file.
		time.Sleep(100 * time.Microsecond)
		if !samePath(f, path) {
			unlinked++
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		// Ensure file exists between iterations so pruner stays active.
		_ = os.WriteFile(filepath.Join(dir, "other.pprof"), []byte("12345"), 0o600)
	}
	close(stop)
	wg.Wait()
	if unlinked > 0 {
		t.Fatalf("Prune unlinked an active locked file %d times", unlinked)
	}
}
