//go:build unix

package stdiopoll

import (
	"errors"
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

	pf, release, err := Promote(blocking, true)
	if err != nil {
		t.Fatalf("Promote(blocking pipe): %v", err)
	}
	if release == nil || pf == blocking {
		t.Fatalf("Promote(blocking pipe) = (same=%v, releaseNil=%v), want distinct owned dup", pf == blocking, release == nil)
	}
	if err := pf.SetReadDeadline(time.Now().Add(5 * time.Millisecond)); err != nil {
		_ = release()
		t.Fatalf("promoted pipe SetReadDeadline: %v", err)
	}
	if err := release(); err != nil {
		t.Fatalf("release promoted pipe: %v", err)
	}
	if _, err := blocking.Stat(); err != nil {
		t.Fatalf("original descriptor closed after releasing promoted dup: %v", err)
	}
	flags, err := unix.FcntlInt(blocking.Fd(), unix.F_GETFL, 0)
	if err != nil {
		t.Fatalf("F_GETFL on blocking pipe after release: %v", err)
	}
	if flags&unix.O_NONBLOCK != 0 {
		t.Fatalf("blocking pipe still has O_NONBLOCK after release (flags=%#x)", flags)
	}
	// Verify a subsequent read on the original blocking descriptor blocks for data
	// rather than failing immediately with EAGAIN.
	readDone := make(chan error, 1)
	go func() {
		var buf [2]byte
		n, rerr := blocking.Read(buf[:])
		if rerr != nil {
			readDone <- rerr
			return
		}
		if string(buf[:n]) != "ok" {
			readDone <- errors.New("unexpected read payload")
			return
		}
		readDone <- nil
	}()
	if _, err := w.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	if err := <-readDone; err != nil {
		t.Fatalf("blocking.Read after release failed: %v", err)
	}

	// Failure after SetNonblock (probeDeadline failure) must also restore blocking mode.
	origProbe := probeDeadlineFn
	probeDeadlineFn = func(*os.File, bool) error { return errors.New("injected probe failure") }
	t.Cleanup(func() { probeDeadlineFn = origProbe })
	if _, _, err := Promote(blocking, true); err == nil {
		t.Fatal("Promote with injected probe failure succeeded, want error")
	}
	probeDeadlineFn = origProbe
	flags, err = unix.FcntlInt(blocking.Fd(), unix.F_GETFL, 0)
	if err != nil {
		t.Fatalf("F_GETFL after failed Promote: %v", err)
	}
	if flags&unix.O_NONBLOCK != 0 {
		t.Fatalf("blocking pipe still has O_NONBLOCK after failed Promote (flags=%#x)", flags)
	}

	// Overlapping promotions of the same blocking Unix socketpair share one
	// non-blocking lease: O_NONBLOCK stays set until the last release runs.
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	peer := os.NewFile(uintptr(fds[0]), "peer")
	sock := os.NewFile(uintptr(fds[1]), "sock")
	defer peer.Close()
	defer sock.Close()
	spfIn, srelIn, err := Promote(sock, true)
	if err != nil {
		t.Fatalf("Promote(blocking socket, read): %v", err)
	}
	spfOut, srelOut, err := Promote(sock, false)
	if err != nil {
		_ = srelIn()
		t.Fatalf("Promote(blocking socket, write): %v", err)
	}
	if srelIn == nil || srelOut == nil || spfIn == sock || spfOut == sock {
		t.Fatalf("Promote(blocking socket) did not return distinct owned dups")
	}
	if err := srelIn(); err != nil {
		t.Fatalf("release first socket dup: %v", err)
	}
	flagsMid, err := unix.FcntlInt(sock.Fd(), unix.F_GETFL, 0)
	if err != nil {
		t.Fatalf("F_GETFL on socket with second dup active: %v", err)
	}
	if flagsMid&unix.O_NONBLOCK == 0 {
		t.Fatalf("socket lost O_NONBLOCK while second promoted dup was still active")
	}
	if err := srelOut(); err != nil {
		t.Fatalf("release second socket dup: %v", err)
	}
	flagsAfter, err := unix.FcntlInt(sock.Fd(), unix.F_GETFL, 0)
	if err != nil {
		t.Fatalf("F_GETFL on socket after all releases: %v", err)
	}
	if flagsAfter&unix.O_NONBLOCK != 0 {
		t.Fatalf("socket still has O_NONBLOCK after all releases (flags=%#x)", flagsAfter)
	}
	if _, err := sock.Stat(); err != nil {
		t.Fatalf("original socket closed after releasing promoted dups: %v", err)
	}
}

func TestPromotePassthroughAndClosedFile(t *testing.T) {
	if pf, rel, err := Promote(nil, true); pf != nil || rel != nil || err != nil {
		t.Fatalf("Promote(nil) = (%v, %v, %v), want (nil, nil, nil)", pf, rel != nil, err)
	}

	// Regular file returns unchanged without error.
	f, err := os.Create(filepath.Join(t.TempDir(), "reg"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if pf, rel, err := Promote(f, true); pf != f || rel != nil || err != nil {
		t.Fatalf("Promote(regular) = (%v, %v, %v), want (f, nil, nil)", pf, rel != nil, err)
	}

	// Non-blocking non-stdio pipe passes through without duplicating.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if pf, rel, err := Promote(r, true); pf != r || rel != nil || err != nil {
		t.Fatalf("Promote(nonblocking pipe) = (%v, %v, %v), want (r, nil, nil)", pf, rel != nil, err)
	}

	// Closed file returns an error.
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Promote(r, true); err == nil {
		t.Fatal("Promote(closed pipe) succeeded, want error")
	}
}
