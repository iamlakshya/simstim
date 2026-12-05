//go:build unix

package hostbinaries

import (
	"context"
	"embed"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestReadDirRejectsFIFOEntriesWithoutBlocking(t *testing.T) {
	runBounded := func(t *testing.T, fn func() error) error {
		t.Helper()
		ch := make(chan error, 1)
		go func() { ch <- fn() }()
		select {
		case err := <-ch:
			return err
		case <-time.After(2 * time.Second):
			t.Fatal("operation blocked on FIFO cache entry")
			return nil
		}
	}

	t.Run("FIFO completion marker", func(t *testing.T) {
		dir := t.TempDir()
		if err := unix.Mkfifo(filepath.Join(dir, cacheCompleteFile), 0o600); err != nil {
			t.Fatalf("mkfifo .complete: %v", err)
		}
		err := runBounded(t, func() error {
			_, rerr := readDir(context.Background(), dir)
			return rerr
		})
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("readDir on FIFO .complete = %v, want not a regular file error", err)
		}
	})

	t.Run("FIFO cached helper", func(t *testing.T) {
		dir := t.TempDir()
		manifest := strings.Repeat("a", 64) + "  host-linux-amd64\n"
		if err := os.WriteFile(filepath.Join(dir, cacheCompleteFile), []byte(manifest), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := unix.Mkfifo(filepath.Join(dir, "host-linux-amd64"), 0o600); err != nil {
			t.Fatalf("mkfifo host-linux-amd64: %v", err)
		}
		err := runBounded(t, func() error {
			_, rerr := readDir(context.Background(), dir)
			return rerr
		})
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("readDir on FIFO helper = %v, want not a regular file error", err)
		}
	})

	t.Run("LoadCached rejects FIFO without blocking", func(t *testing.T) {
		cacheRoot := t.TempDir()
		dir := filepath.Join(cacheRoot, "helpers", "1.2.3")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := unix.Mkfifo(filepath.Join(dir, cacheCompleteFile), 0o600); err != nil {
			t.Fatalf("mkfifo .complete: %v", err)
		}
		store := NewStore(embed.FS{})
		done := make(chan bool, 1)
		go func() {
			done <- store.LoadCached(context.Background(), "1.2.3", cacheRoot)
		}()
		select {
		case ok := <-done:
			if ok {
				t.Fatal("LoadCached accepted FIFO .complete marker")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("LoadCached blocked on FIFO .complete marker")
		}
	})
}
