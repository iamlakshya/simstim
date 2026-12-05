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

	for _, mode := range []struct {
		name string
		kcmp func(uintptr, uintptr) (bool, bool)
	}{
		{name: "default", kcmp: kcmpSameFile},
		{name: "append_probe_fallback", kcmp: func(uintptr, uintptr) (bool, bool) { return false, false }},
	} {
		t.Run("FIFO/"+mode.name, func(t *testing.T) {
			origKCMP := kcmpSameFileFn
			kcmpSameFileFn = mode.kcmp
			t.Cleanup(func() { kcmpSameFileFn = origKCMP })

			fifoPath := filepath.Join(t.TempDir(), "named.fifo")
			if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
				t.Fatal(err)
			}

			// 1. Two independently opened blocking handles to the same FIFO
			// must get separate leases and each restore its own blocking mode.
			fifo1 := openBlockingFIFO(t, fifoPath, "fifo1")
			defer fifo1.Close()
			fifo2 := openBlockingFIFO(t, fifoPath, "fifo2")
			defer fifo2.Close()

			pf1, rel1, err := Promote(fifo1, true)
			if err != nil {
				t.Fatalf("Promote(fifo1): %v", err)
			}
			pf2, rel2, err := Promote(fifo2, true)
			if err != nil {
				_ = rel1()
				t.Fatalf("Promote(fifo2): %v", err)
			}
			if rel1 == nil || rel2 == nil || pf1 == fifo1 || pf2 == fifo2 {
				_ = rel1()
				_ = rel2()
				t.Fatal("Promote(blocking FIFO) did not return distinct owned dups")
			}
			if err := rel1(); err != nil {
				_ = rel2()
				t.Fatalf("release fifo1: %v", err)
			}
			if flags := mustFileFlags(t, fifo1); flags&unix.O_NONBLOCK != 0 {
				_ = rel2()
				t.Fatalf("fifo1 still has O_NONBLOCK after its own release (flags=%#x)", flags)
			}
			if flags := mustFileFlags(t, fifo2); flags&unix.O_NONBLOCK == 0 {
				_ = rel2()
				t.Fatalf("fifo2 lost O_NONBLOCK while still promoted (flags=%#x)", flags)
			}
			if err := rel2(); err != nil {
				t.Fatalf("release fifo2: %v", err)
			}
			if flags := mustFileFlags(t, fifo2); flags&unix.O_NONBLOCK != 0 {
				t.Fatalf("fifo2 still has O_NONBLOCK after release (flags=%#x)", flags)
			}
			assertBlockingRead(t, fifo1, fifo2, "a1")
			assertBlockingRead(t, fifo2, fifo1, "b2")

			// 2. Independent blocking and already-nonblocking handles to the
			// same FIFO must retain each open file description's original mode
			// in both acquisition and release orders.
			fifoNB := openBlockingFIFO(t, fifoPath, "fifoNB")
			defer fifoNB.Close()
			mustSetNonblock(t, fifoNB, true)

			// Blocking first, non-blocking second; release non-blocking last
			// (conflating them would clear O_NONBLOCK on fifoNB and strand fifo1).
			_, relBlk, err := Promote(fifo1, true)
			if err != nil {
				t.Fatalf("Promote(fifo1 before fifoNB): %v", err)
			}
			_, relNB, err := Promote(fifoNB, true)
			if err != nil {
				_ = relBlk()
				t.Fatalf("Promote(fifoNB after fifo1): %v", err)
			}
			if err := relBlk(); err != nil {
				_ = relNB()
				t.Fatalf("release fifo1 (before fifoNB): %v", err)
			}
			if flags := mustFileFlags(t, fifo1); flags&unix.O_NONBLOCK != 0 {
				_ = relNB()
				t.Fatalf("fifo1 still non-blocking after release (flags=%#x)", flags)
			}
			if flags := mustFileFlags(t, fifoNB); flags&unix.O_NONBLOCK == 0 {
				_ = relNB()
				t.Fatalf("fifoNB lost O_NONBLOCK when fifo1 released (flags=%#x)", flags)
			}
			if err := relNB(); err != nil {
				t.Fatalf("release fifoNB: %v", err)
			}
			if flags := mustFileFlags(t, fifoNB); flags&unix.O_NONBLOCK == 0 || flags&unix.O_APPEND != 0 {
				t.Fatalf("fifoNB flags mutated after release (flags=%#x)", flags)
			}

			// Blocking first, non-blocking second; release non-blocking first.
			_, relBlk, err = Promote(fifo1, true)
			if err != nil {
				t.Fatalf("Promote(fifo1 before fifoNB, reverse release): %v", err)
			}
			_, relNB, err = Promote(fifoNB, true)
			if err != nil {
				_ = relBlk()
				t.Fatalf("Promote(fifoNB after fifo1, reverse release): %v", err)
			}
			if err := relNB(); err != nil {
				_ = relBlk()
				t.Fatalf("release fifoNB before fifo1: %v", err)
			}
			if flags := mustFileFlags(t, fifo1); flags&unix.O_NONBLOCK == 0 {
				_ = relBlk()
				t.Fatalf("fifo1 lost O_NONBLOCK when independent fifoNB released (flags=%#x)", flags)
			}
			if flags := mustFileFlags(t, fifoNB); flags&unix.O_NONBLOCK == 0 || flags&unix.O_APPEND != 0 {
				_ = relBlk()
				t.Fatalf("fifoNB flags mutated on early release (flags=%#x)", flags)
			}
			if err := relBlk(); err != nil {
				t.Fatalf("release fifo1 after fifoNB: %v", err)
			}
			if flags := mustFileFlags(t, fifo1); flags&unix.O_NONBLOCK != 0 || flags&unix.O_APPEND != 0 {
				t.Fatalf("fifo1 still non-blocking after final release (flags=%#x)", flags)
			}

			// Non-blocking first, blocking second.
			_, relNB, err = Promote(fifoNB, true)
			if err != nil {
				t.Fatalf("Promote(fifoNB first): %v", err)
			}
			_, relBlk, err = Promote(fifo1, true)
			if err != nil {
				_ = relNB()
				t.Fatalf("Promote(fifo1 after fifoNB): %v", err)
			}
			if err := relNB(); err != nil {
				_ = relBlk()
				t.Fatalf("release fifoNB first: %v", err)
			}
			if err := relBlk(); err != nil {
				t.Fatalf("release fifo1 second: %v", err)
			}
			if flags := mustFileFlags(t, fifo1); flags&unix.O_NONBLOCK != 0 || flags&unix.O_APPEND != 0 {
				t.Fatalf("fifo1 not restored to blocking after overlapping fifoNB (flags=%#x)", flags)
			}
			if flags := mustFileFlags(t, fifoNB); flags&unix.O_NONBLOCK == 0 || flags&unix.O_APPEND != 0 {
				t.Fatalf("fifoNB did not keep O_NONBLOCK (flags=%#x)", flags)
			}

			// 3. Two distinct *os.File handles sharing one open file description
			// via F_DUPFD_CLOEXEC must share a single lease.
			fifo1Dup := dupFile(t, fifo1, "fifo1-dup")
			defer fifo1Dup.Close()

			_, relOrig, err := Promote(fifo1, true)
			if err != nil {
				t.Fatalf("Promote(fifo1 for shared dup): %v", err)
			}
			_, relDup, err := Promote(fifo1Dup, false)
			if err != nil {
				_ = relOrig()
				t.Fatalf("Promote(fifo1Dup): %v", err)
			}
			if err := relOrig(); err != nil {
				_ = relDup()
				t.Fatalf("release fifo1 while dup active: %v", err)
			}
			if flags := mustFileFlags(t, fifo1Dup); flags&unix.O_NONBLOCK == 0 {
				_ = relDup()
				t.Fatalf("shared FIFO open file description lost O_NONBLOCK while dup active (flags=%#x)", flags)
			}
			if err := relDup(); err != nil {
				t.Fatalf("release fifo1Dup: %v", err)
			}
			if flags := mustFileFlags(t, fifo1); flags&unix.O_NONBLOCK != 0 || flags&unix.O_APPEND != 0 {
				t.Fatalf("shared FIFO still non-blocking after final release (flags=%#x)", flags)
			}

			nonblockMu.Lock()
			leaked := len(nonblockLeases)
			nonblockMu.Unlock()
			if leaked != 0 {
				t.Fatalf("nonblockLeases leaked %d entries", leaked)
			}
		})
	}
}

func openBlockingFIFO(t *testing.T, path, name string) *os.File {
	t.Helper()
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open FIFO %s: %v", name, err)
	}
	return os.NewFile(uintptr(fd), name)
}

func dupFile(t *testing.T, f *os.File, name string) *os.File {
	t.Helper()
	sc, err := f.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn(%s): %v", f.Name(), err)
	}
	var fd int
	var dupErr error
	if cerr := sc.Control(func(origFD uintptr) {
		fd, dupErr = unix.FcntlInt(origFD, unix.F_DUPFD_CLOEXEC, 0)
	}); cerr != nil {
		t.Fatalf("Control(%s): %v", f.Name(), cerr)
	}
	if dupErr != nil {
		t.Fatalf("F_DUPFD_CLOEXEC(%s): %v", f.Name(), dupErr)
	}
	return os.NewFile(uintptr(fd), name)
}

func mustSetNonblock(t *testing.T, f *os.File, nonblocking bool) {
	t.Helper()
	sc, err := f.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn(%s): %v", f.Name(), err)
	}
	var setErr error
	if cerr := sc.Control(func(fd uintptr) {
		setErr = unix.SetNonblock(int(fd), nonblocking)
	}); cerr != nil {
		t.Fatalf("Control(%s): %v", f.Name(), cerr)
	}
	if setErr != nil {
		t.Fatalf("SetNonblock(%s, %v): %v", f.Name(), nonblocking, setErr)
	}
}

func assertBlockingRead(t *testing.T, r, w *os.File, payload string) {
	t.Helper()
	readDone := make(chan error, 1)
	go func() {
		buf := make([]byte, len(payload))
		n, err := r.Read(buf)
		if err != nil {
			readDone <- err
			return
		}
		if string(buf[:n]) != payload {
			readDone <- errors.New("unexpected FIFO payload")
			return
		}
		readDone <- nil
	}()
	if _, err := w.Write([]byte(payload)); err != nil {
		t.Fatalf("write FIFO %s: %v", w.Name(), err)
	}
	if err := <-readDone; err != nil {
		t.Fatalf("blocking read on %s after release failed: %v", r.Name(), err)
	}
}

func mustFileFlags(t *testing.T, f *os.File) int {
	t.Helper()
	sc, err := f.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn(%s): %v", f.Name(), err)
	}
	var flags int
	var getErr error
	if cerr := sc.Control(func(fd uintptr) {
		flags, getErr = unix.FcntlInt(fd, unix.F_GETFL, 0)
	}); cerr != nil {
		t.Fatalf("Control(%s): %v", f.Name(), cerr)
	}
	if getErr != nil {
		t.Fatalf("F_GETFL(%s): %v", f.Name(), getErr)
	}
	return flags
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
