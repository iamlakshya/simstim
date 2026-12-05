//go:build unix

package guest

import (
	"archive/tar"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/link"
)

func TestOpenLayerRegularFileRejectsSymlinkAndFIFOWithoutHanging(t *testing.T) {
	dir := t.TempDir()
	secretPath := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(secretPath, []byte("TOP-SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretPath, filepath.Join(dir, "raced-abs-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("secret.txt", filepath.Join(dir, "raced-rel-link")); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(dir, "raced-fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	// Both an escaping absolute symlink and an in-root relative symlink must be
	// refused without opening the target file.
	for _, name := range []string{"raced-abs-link", "raced-rel-link"} {
		if f, _, err := openRootRegularNoFollow(root, name); err == nil {
			_ = f.Close()
			t.Fatalf("openRootRegularNoFollow(%s) followed symlink, want error", name)
		}
	}

	// FIFO replacement race must return immediately (O_NONBLOCK) as errLayerNotRegular.
	done := make(chan error, 1)
	go func() {
		f, _, err := openRootRegularNoFollow(root, "raced-fifo")
		if f != nil {
			_ = f.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, errLayerNotRegular) {
			t.Fatalf("openRootRegularNoFollow(fifo) err = %v, want errLayerNotRegular", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("openRootRegularNoFollow hung opening FIFO")
	}

	// Root directory rename must not defeat os.Root's pinned fd (Agy #1),
	// and returned regular files must have O_NONBLOCK cleared.
	pinnedDir := filepath.Join(t.TempDir(), "orig")
	movedDir := filepath.Join(filepath.Dir(pinnedDir), "moved")
	if err := os.MkdirAll(pinnedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pinnedDir, "ok.txt"), []byte("pinned"), 0o600); err != nil {
		t.Fatal(err)
	}
	pinnedRoot, err := os.OpenRoot(pinnedDir)
	if err != nil {
		t.Fatal(err)
	}
	defer pinnedRoot.Close()
	if err := os.Rename(pinnedDir, movedDir); err != nil {
		t.Fatal(err)
	}
	pf, _, err := openRootRegularNoFollow(pinnedRoot, "ok.txt")
	if err != nil {
		t.Fatalf("openRootRegularNoFollow after root dir rename failed: %v", err)
	}
	defer pf.Close()
	data, err := io.ReadAll(pf)
	if err != nil || string(data) != "pinned" {
		t.Fatalf("read pinned file = (%q, %v), want pinned", string(data), err)
	}
}

func TestWriteLayerRegularFileUsesOpenedInodeNotStaleLstat(t *testing.T) {
	dir := t.TempDir()
	origA := filepath.Join(dir, "a")
	origB := filepath.Join(dir, "b")
	if err := os.WriteFile(origA, []byte("ORIGINAL-DATA"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(origA, origB); err != nil {
		t.Fatal(err)
	}
	// Atomically replace "a" with a distinct inode while "b" retains the original inode.
	tmp := filepath.Join(dir, "a.tmp")
	if err := os.WriteFile(tmp, []byte("REPLACEMENT!!"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, origA); err != nil {
		t.Fatal(err)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	var buf []byte
	pw := &byteSliceWriter{buf: &buf}
	tw := tar.NewWriter(pw)
	seen := map[devInoKey]string{}
	copyBuf := make([]byte, 4096)
	if err := writeLayerRegularFile(tw, root, "a", seen, copyBuf); err != nil {
		t.Fatalf("writeLayerRegularFile(a): %v", err)
	}
	if err := writeLayerTarEntry(tw, root, "b", seen, copyBuf); err != nil {
		t.Fatalf("writeLayerTarEntry(b): %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	tr := tar.NewReader(&byteSliceReader{data: buf})
	got := map[string]string{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("tar next: %v", err)
		}
		if hdr.Typeflag == tar.TypeLink {
			t.Fatalf("entry %q unexpectedly became hardlink to %q after replacement", hdr.Name, hdr.Linkname)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		got[hdr.Name] = string(body)
	}
	if got["a"] != "REPLACEMENT!!" || got["b"] != "ORIGINAL-DATA" {
		t.Fatalf("tar contents = %v, want a=REPLACEMENT!! b=ORIGINAL-DATA", got)
	}
}

type byteSliceWriter struct{ buf *[]byte }

func (w *byteSliceWriter) Write(p []byte) (int, error) {
	*w.buf = append(*w.buf, p...)
	return len(p), nil
}

type byteSliceReader struct {
	data []byte
	off  int
}

func (r *byteSliceReader) Read(p []byte) (int, error) {
	if r.off >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.off:])
	r.off += n
	return n, nil
}

func TestServeLayerAbortsOnUnreadableFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses 0000 file mode")
	}
	saveRoot := t.TempDir()
	etcDir := filepath.Join(saveRoot, "etc")
	if err := os.MkdirAll(etcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(etcDir, "ok.conf"), []byte("ok=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	unreadable := filepath.Join(etcDir, "unreadable.conf")
	if err := os.WriteFile(unreadable, []byte("secret"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadable, 0o600) })

	r := &runner{
		runDir: t.TempDir(),
		opts: RunOptions{
			MicroVM:      true,
			SaveRootDir:  saveRoot,
			SaveSyncFunc: func() {},
		},
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	guestSess := link.New(c1, link.Guest, link.Options{})
	supSess := link.New(c2, link.Supervisor, link.Options{})
	defer guestSess.Close()
	defer supSess.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		st, err := guestSess.Accept(ctx)
		if err != nil {
			return
		}
		r.serveLayer(ctx, st)
	}()

	st, err := supSess.Open(ctx, link.KindLayer, LayerHeader{GuestHome: "/home/agent"})
	if err != nil {
		t.Fatalf("open layer stream: %v", err)
	}
	defer st.Close()

	tr := tar.NewReader(st)
	var readErr error
	for {
		_, err := tr.Next()
		if err != nil {
			readErr = err
			break
		}
	}
	<-done
	if errors.Is(readErr, io.EOF) {
		t.Fatal("serveLayer produced clean tar EOF despite EACCES on etc/unreadable.conf")
	}
}

func TestServeLayerAbortsOnContextCancel(t *testing.T) {
	saveRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(saveRoot, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(saveRoot, "etc", "a.conf"), []byte("a=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	r := &runner{
		runDir: t.TempDir(),
		opts: RunOptions{
			MicroVM:      true,
			SaveRootDir:  saveRoot,
			SaveSyncFunc: cancel, // cancel right before the walk starts
		},
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	guestSess := link.New(c1, link.Guest, link.Options{})
	supSess := link.New(c2, link.Supervisor, link.Options{})
	defer guestSess.Close()
	defer supSess.Close()

	openCtx, openCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer openCancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		st, err := guestSess.Accept(openCtx)
		if err != nil {
			return
		}
		r.serveLayer(ctx, st)
	}()

	st, err := supSess.Open(openCtx, link.KindLayer, LayerHeader{GuestHome: "/home/agent"})
	if err != nil {
		t.Fatalf("open layer stream: %v", err)
	}
	defer st.Close()

	tr := tar.NewReader(st)
	_, readErr := tr.Next()
	<-done
	if errors.Is(readErr, io.EOF) {
		t.Fatal("serveLayer produced clean tar EOF after context cancellation")
	}
}
