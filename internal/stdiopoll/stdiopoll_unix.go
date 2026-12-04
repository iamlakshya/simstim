//go:build unix

package stdiopoll

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type openDescKey struct {
	dev     any
	ino     uint64
	accMode int
}

type nonblockLease struct {
	refs            int
	restoreBlocking bool
	origs           []*os.File
}

var (
	nonblockMu      sync.Mutex
	nonblockLeases  = map[openDescKey]*nonblockLease{}
	probeDeadlineFn = probeDeadline
)

// Promote returns a pollable *os.File for f so Go's netpoller can interrupt
// blocked reads and writes with deadlines and Close.
//
// When f is a pipe or socket that either is process stdio (os.Stdin,
// os.Stdout, os.Stderr) or arrived in blocking mode (returning
// os.ErrNoDeadline), Promote duplicates its descriptor with F_DUPFD_CLOEXEC,
// takes a reference-counted non-blocking lease on the underlying kernel open
// file description, sets O_NONBLOCK and wraps it with os.NewFile so Go
// registers the duplicate with epoll or kqueue. In that case release is
// non-nil and the caller must call release once duplicate I/O has stopped;
// release closes pf and restores f's original blocking mode once the last
// active promotion sharing that open file description finishes, without ever
// closing f itself.
//
// For nil, regular files, terminals, or non-process-stdio descriptors that
// already support deadlines, Promote returns (f, nil, nil).
func Promote(f *os.File, forRead bool) (pf *os.File, release func() error, err error) {
	if f == nil {
		return nil, nil, nil
	}
	probeErr := probeDeadline(f, forRead)
	if probeErr != nil && !errors.Is(probeErr, os.ErrNoDeadline) {
		return nil, nil, fmt.Errorf("probe stdio deadline: %w", probeErr)
	}
	if probeErr == nil && !IsProcessStdio(f) {
		return f, nil, nil
	}
	info, err := f.Stat()
	if err != nil {
		return nil, nil, fmt.Errorf("stat stdio stream: %w", err)
	}
	if info.Mode()&(os.ModeNamedPipe|os.ModeSocket) == 0 {
		return f, nil, nil
	}
	sc, err := f.SyscallConn()
	if err != nil {
		return nil, nil, fmt.Errorf("access stdio descriptor: %w", err)
	}
	var dupFD int
	var dupErr error
	if cerr := sc.Control(func(fd uintptr) {
		dupFD, dupErr = unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0)
	}); cerr != nil {
		return nil, nil, fmt.Errorf("duplicate stdio descriptor: %w", cerr)
	}
	if dupErr != nil {
		return nil, nil, fmt.Errorf("duplicate stdio descriptor: %w", dupErr)
	}
	key, err := acquireNonblockLease(dupFD, f)
	if err != nil {
		_ = unix.Close(dupFD)
		return nil, nil, err
	}
	pf = os.NewFile(uintptr(dupFD), f.Name())
	var once sync.Once
	var relErr error
	release = func() error {
		once.Do(func() {
			cerr := pf.Close()
			if cerr != nil && !errors.Is(cerr, os.ErrClosed) {
				relErr = cerr
			}
			releaseNonblockLease(key, f)
		})
		return relErr
	}
	if err := probeDeadlineFn(pf, forRead); err != nil {
		_ = release()
		return nil, nil, fmt.Errorf("verify non-blocking stdio deadline: %w", err)
	}
	return pf, release, nil
}

func acquireNonblockLease(dupFD int, orig *os.File) (openDescKey, error) {
	var st unix.Stat_t
	if err := unix.Fstat(dupFD, &st); err != nil {
		return openDescKey{}, fmt.Errorf("stat duplicated stdio descriptor: %w", err)
	}
	nonblockMu.Lock()
	defer nonblockMu.Unlock()

	flags, err := unix.FcntlInt(uintptr(dupFD), unix.F_GETFL, 0)
	if err != nil {
		return openDescKey{}, fmt.Errorf("read stdio descriptor flags: %w", err)
	}
	key := openDescKey{
		dev:     st.Dev,
		ino:     st.Ino,
		accMode: flags & unix.O_ACCMODE,
	}
	if lease, ok := nonblockLeases[key]; ok {
		if flags&unix.O_NONBLOCK == 0 {
			if err := unix.SetNonblock(dupFD, true); err != nil {
				return openDescKey{}, fmt.Errorf("set non-blocking stdio descriptor: %w", err)
			}
		}
		lease.refs++
		lease.origs = append(lease.origs, orig)
		return key, nil
	}
	wasBlocking := flags&unix.O_NONBLOCK == 0
	if wasBlocking {
		if err := unix.SetNonblock(dupFD, true); err != nil {
			return openDescKey{}, fmt.Errorf("set non-blocking stdio descriptor: %w", err)
		}
	}
	nonblockLeases[key] = &nonblockLease{
		refs:            1,
		restoreBlocking: wasBlocking,
		origs:           []*os.File{orig},
	}
	return key, nil
}

func releaseNonblockLease(key openDescKey, orig *os.File) {
	nonblockMu.Lock()
	defer nonblockMu.Unlock()

	lease, ok := nonblockLeases[key]
	if !ok {
		return
	}
	lease.refs--
	if lease.refs > 0 {
		return
	}
	delete(nonblockLeases, key)
	if !lease.restoreBlocking {
		return
	}
	if restoreBlockingFile(orig) {
		return
	}
	for _, candidate := range lease.origs {
		if candidate != orig && restoreBlockingFile(candidate) {
			return
		}
	}
}

func restoreBlockingFile(f *os.File) bool {
	if f == nil {
		return false
	}
	sc, err := f.SyscallConn()
	if err != nil {
		return false
	}
	var setErr error
	if cerr := sc.Control(func(fd uintptr) {
		setErr = unix.SetNonblock(int(fd), false)
	}); cerr != nil {
		return false
	}
	return setErr == nil
}

func probeDeadline(f *os.File, forRead bool) error {
	if forRead {
		if err := f.SetReadDeadline(time.Time{}); err != nil {
			return fmt.Errorf("set read deadline: %w", err)
		}
		return nil
	}
	if err := f.SetWriteDeadline(time.Time{}); err != nil {
		return fmt.Errorf("set write deadline: %w", err)
	}
	return nil
}
