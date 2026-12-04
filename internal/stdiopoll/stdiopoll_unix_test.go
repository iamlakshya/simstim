//go:build unix

package stdiopoll

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestIsProcessStdio(t *testing.T) {
	if !IsProcessStdio(os.Stdin) || !IsProcessStdio(os.Stdout) || !IsProcessStdio(os.Stderr) {
		t.Fatal("IsProcessStdio returned false for process standard streams")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if IsProcessStdio(r) || IsProcessStdio(nil) || IsProcessStdio("stdin") {
		t.Fatal("IsProcessStdio returned true for non-stdio value")
	}
}

func TestPromoteBlockingPipeAndSocket(t *testing.T) {
	// Blocking pipe is promoted to an owned pollable duplicate; closing the
	// duplicate leaves the original descriptor open.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()

	// Make a raw blocking *os.File wrapping a duplicate of r.
	rawFD, err := unix.FcntlInt(r.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.SetNonblock(rawFD, false); err != nil {
		_ = unix.Close(rawFD)
		t.Fatal(err)
	}
	blocking := os.NewFile(uintptr(rawFD), "blocking-pipe")
	defer blocking.Close()

	pf, owned, err := Promote(blocking, true)
	if err != nil {
		t.Fatalf("Promote(blocking pipe): %v", err)
	}
	if !owned || pf == blocking {
		t.Fatalf("Promote(blocking pipe) = (same=%v, owned=%v), want distinct owned dup", pf == blocking, owned)
	}
	if err := pf.SetReadDeadline(time.Now().Add(5 * time.Millisecond)); err != nil {
		_ = pf.Close()
		t.Fatalf("promoted pipe SetReadDeadline: %v", err)
	}
	if err := pf.Close(); err != nil {
		t.Fatalf("close promoted pipe: %v", err)
	}
	if _, err := blocking.Stat(); err != nil {
		t.Fatalf("original descriptor closed after closing promoted dup: %v", err)
	}

	// Blocking Unix socketpair is also promoted.
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	peer := os.NewFile(uintptr(fds[0]), "peer")
	sock := os.NewFile(uintptr(fds[1]), "sock")
	defer peer.Close()
	defer sock.Close()
	spf, sowned, err := Promote(sock, false)
	if err != nil {
		t.Fatalf("Promote(blocking socket): %v", err)
	}
	if !sowned || spf == sock {
		t.Fatalf("Promote(blocking socket) = (same=%v, owned=%v), want distinct owned dup", spf == sock, sowned)
	}
	_ = spf.Close()
	if _, err := sock.Stat(); err != nil {
		t.Fatalf("original socket closed after closing promoted dup: %v", err)
	}
}

func TestPromotePassthroughAndClosedFile(t *testing.T) {
	if pf, owned, err := Promote(nil, true); pf != nil || owned || err != nil {
		t.Fatalf("Promote(nil) = (%v, %v, %v), want (nil, false, nil)", pf, owned, err)
	}

	// Regular file returns unchanged without error.
	f, err := os.Create(filepath.Join(t.TempDir(), "reg"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if pf, owned, err := Promote(f, true); pf != f || owned || err != nil {
		t.Fatalf("Promote(regular) = (%v, %v, %v), want (f, false, nil)", pf, owned, err)
	}

	// Non-blocking non-stdio pipe passes through without duplicating.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if pf, owned, err := Promote(r, true); pf != r || owned || err != nil {
		t.Fatalf("Promote(nonblocking pipe) = (%v, %v, %v), want (r, false, nil)", pf, owned, err)
	}

	// Closed file returns an error.
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Promote(r, true); err == nil {
		t.Fatal("Promote(closed pipe) succeeded, want error")
	}
}
