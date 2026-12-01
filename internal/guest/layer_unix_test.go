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
		if f, _, err := openLayerRegularFile(root, name); err == nil {
			_ = f.Close()
			t.Fatalf("openLayerRegularFile(%s) followed symlink, want error", name)
		}
	}

	// FIFO replacement race must return immediately (O_NONBLOCK) as errLayerNotRegular.
	done := make(chan error, 1)
	go func() {
		f, _, err := openLayerRegularFile(root, "raced-fifo")
		if f != nil {
			_ = f.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, errLayerNotRegular) {
			t.Fatalf("openLayerRegularFile(fifo) err = %v, want errLayerNotRegular", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("openLayerRegularFile hung opening FIFO")
	}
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
