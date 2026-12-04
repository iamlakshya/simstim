package host

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestCloneOrSparseCopyAndDirTree(t *testing.T) {
	tmp := t.TempDir()
	srcFile := filepath.Join(tmp, "disk.img")
	f, err := os.Create(srcFile)
	if err != nil {
		t.Fatal(err)
	}
	const totalSize = 4 << 20
	if err := f.Truncate(totalSize); err != nil {
		t.Fatal(err)
	}
	headData := []byte("HEAD-DATA-BLOCK")
	tailData := []byte("TAIL-DATA-BLOCK")
	if _, err := f.WriteAt(headData, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(tailData, totalSize-int64(len(tailData))); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	dstFile := filepath.Join(tmp, "copy.img")
	ticks := 0
	if err := CloneOrSparseCopyFile(srcFile, dstFile, 0o600, func() error {
		ticks++
		return nil
	}); err != nil {
		t.Fatalf("CloneOrSparseCopyFile: %v", err)
	}
	if ticks == 0 {
		t.Error("expected onProgress to be invoked at least once")
	}
	got, err := os.ReadFile(dstFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != totalSize {
		t.Fatalf("copied size = %d, want %d", len(got), totalSize)
	}
	if !bytes.HasPrefix(got, headData) || !bytes.HasSuffix(got, tailData) {
		t.Fatal("copied sparse file head/tail mismatch")
	}

	// Aborted onProgress deletes partial destination file.
	abortDst := filepath.Join(tmp, "abort.img")
	errAbort := errors.New("renew failed")
	if err := CloneOrSparseCopyFile(srcFile, abortDst, 0o600, func() error { return errAbort }); !errors.Is(err, errAbort) {
		t.Fatalf("abort err = %v, want %v", err, errAbort)
	}
	if _, err := os.Stat(abortDst); !os.IsNotExist(err) {
		t.Fatalf("aborted destination file still exists: %v", err)
	}

	// CloneDirTree preserves regular files, subdirs, relative symlinks verbatim, and skips FIFOs.
	srcTree := filepath.Join(tmp, "src-tree")
	dstTree := filepath.Join(tmp, "dst-tree")
	if err := os.MkdirAll(filepath.Join(srcTree, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcTree, "sub", "note.txt"), []byte("hello"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../outside-secret", filepath.Join(srcTree, "escape-link")); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(srcTree, "pipe")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if err := CloneDirTree(srcTree, dstTree, nil); err != nil {
		t.Fatalf("CloneDirTree: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(dstTree, "sub", "note.txt"))
	if err != nil || string(b) != "hello" {
		t.Fatalf("copied file = %q err=%v", string(b), err)
	}
	linkTarget, err := os.Readlink(filepath.Join(dstTree, "escape-link"))
	if err != nil || linkTarget != "../outside-secret" {
		t.Fatalf("copied symlink = %q err=%v", linkTarget, err)
	}
	if _, err := os.Lstat(filepath.Join(dstTree, "pipe")); !os.IsNotExist(err) {
		t.Fatalf("FIFO should be skipped, stat err=%v", err)
	}
}
