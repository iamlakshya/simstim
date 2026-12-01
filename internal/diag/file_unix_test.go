//go:build unix

package diag

import (
	"context"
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

func TestTurnOverNeverAllowsSecondWriterHijack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trace.jsonl")
	w1, err := Open(path, 128)
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var hijacks int
	var otherErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			w2, oerr := Open(path, 128)
			if oerr == nil {
				hijacks++
				_ = w2.Close()
				return
			}
			if !errors.Is(oerr, ErrFileInUse) {
				otherErr = oerr
				return
			}
		}
	}()

	for i := range 500 {
		w1.Add(Record{T: int64(i + 1), Cat: CatAttach, Ev: "read", N: 4096})
		if i%10 == 0 {
			time.Sleep(time.Millisecond)
		}
	}
	close(stop)
	wg.Wait()
	if err := w1.Close(); err != nil {
		t.Fatalf("writer 1 failed across concurrent rotation: %v", err)
	}
	if hijacks > 0 {
		t.Fatalf("second writer hijacked trace path %d times during rotation", hijacks)
	}
	if otherErr != nil {
		t.Fatalf("competing Open returned unexpected non-ErrFileInUse error: %v", otherErr)
	}
}

func TestCreatePrivateEnforcesMode0600AndUniqueExcl(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "loose.pprof")
	if err := os.WriteFile(existing, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(existing, 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := CreatePrivate(existing)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(existing)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("CreatePrivate left existing file mode %04o, want 0600", st.Mode().Perm())
	}

	// Concurrent WriteProfile calls in the same second get distinct O_EXCL paths.
	const n = 8
	paths := make(chan string, n)
	errs := make(chan error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			p, perr := WriteProfile(context.Background(), ProfileHeap, 0, dir)
			if perr != nil {
				errs <- perr
				return
			}
			paths <- p
		}()
	}
	close(start)
	wg.Wait()
	close(paths)
	close(errs)
	for perr := range errs {
		t.Fatalf("concurrent WriteProfile failed: %v", perr)
	}
	seen := map[string]bool{}
	for p := range paths {
		if seen[p] {
			t.Fatalf("concurrent WriteProfile collided on %s", p)
		}
		seen[p] = true
		checkGzip(t, p)
	}
	if len(seen) != n {
		t.Fatalf("got %d unique profile files, want %d", len(seen), n)
	}
}
