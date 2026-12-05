//go:build unix

package stdiopoll

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type openDescKey struct {
	dev     any
	ino     uint64
	accMode int
}

type nonblockLeaseEntry struct {
	orig *os.File
	pf   *os.File
}

type nonblockLease struct {
	refs            int
	restoreBlocking bool
	entries         []*nonblockLeaseEntry
	origs           []*os.File
}

var (
	nonblockMu      sync.Mutex
	nonblockLeases  = map[openDescKey][]*nonblockLease{}
	probeDeadlineFn = probeDeadline
	kcmpSameFileFn  = kcmpSameFile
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
	key, lease, entry, err := acquireNonblockLease(dupFD, f)
	if err != nil {
		_ = unix.Close(dupFD)
		return nil, nil, err
	}
	pf = entry.pf
	var once sync.Once
	var relErr error
	release = func() error {
		once.Do(func() {
			cerr := pf.Close()
			if cerr != nil && !errors.Is(cerr, os.ErrClosed) {
				relErr = cerr
			}
			releaseNonblockLease(key, lease, entry)
		})
		return relErr
	}
	if err := probeDeadlineFn(pf, forRead); err != nil {
		_ = release()
		return nil, nil, fmt.Errorf("verify non-blocking stdio deadline: %w", err)
	}
	return pf, release, nil
}

func acquireNonblockLease(dupFD int, orig *os.File) (openDescKey, *nonblockLease, *nonblockLeaseEntry, error) {
	if dupFD < 0 {
		return openDescKey{}, nil, nil, fmt.Errorf("invalid duplicated stdio descriptor: %d", dupFD)
	}
	var st unix.Stat_t
	if err := unix.Fstat(dupFD, &st); err != nil {
		return openDescKey{}, nil, nil, fmt.Errorf("stat duplicated stdio descriptor: %w", err)
	}
	fd := uintptr(dupFD)
	nonblockMu.Lock()
	defer nonblockMu.Unlock()

	flags, err := unix.FcntlInt(fd, unix.F_GETFL, 0)
	if err != nil {
		return openDescKey{}, nil, nil, fmt.Errorf("read stdio descriptor flags: %w", err)
	}
	key := openDescKey{
		dev:     st.Dev,
		ino:     st.Ino,
		accMode: flags & unix.O_ACCMODE,
	}
	if lease := findSharedLeaseLocked(key, fd, flags, orig); lease != nil {
		if flags&unix.O_NONBLOCK == 0 {
			if err := unix.SetNonblock(dupFD, true); err != nil {
				return openDescKey{}, nil, nil, fmt.Errorf("set non-blocking stdio descriptor: %w", err)
			}
		}
		entry := &nonblockLeaseEntry{
			orig: orig,
			pf:   os.NewFile(fd, orig.Name()),
		}
		lease.refs++
		lease.entries = append(lease.entries, entry)
		lease.addOrig(orig)
		return key, lease, entry, nil
	}
	wasBlocking := flags&unix.O_NONBLOCK == 0
	if wasBlocking {
		if err := unix.SetNonblock(dupFD, true); err != nil {
			return openDescKey{}, nil, nil, fmt.Errorf("set non-blocking stdio descriptor: %w", err)
		}
	}
	entry := &nonblockLeaseEntry{
		orig: orig,
		pf:   os.NewFile(fd, orig.Name()),
	}
	lease := &nonblockLease{
		refs:            1,
		restoreBlocking: wasBlocking,
		entries:         []*nonblockLeaseEntry{entry},
		origs:           []*os.File{orig},
	}
	nonblockLeases[key] = append(nonblockLeases[key], lease)
	return key, lease, entry, nil
}

func findSharedLeaseLocked(key openDescKey, dupFD uintptr, dupFlags int, orig *os.File) *nonblockLease {
	for _, lease := range nonblockLeases[key] {
		if sameOpenFileDescription(dupFD, dupFlags, orig, lease) {
			return lease
		}
	}
	return nil
}

func sameOpenFileDescription(dupFD uintptr, dupFlags int, orig *os.File, lease *nonblockLease) bool {
	if orig != nil && slices.Contains(lease.origs, orig) {
		return true
	}
	var matched bool
	withLeaseFD(lease, func(leaseFD uintptr) {
		matched = sameOpenFileDescriptionFD(dupFD, dupFlags, leaseFD)
	})
	return matched
}

func sameOpenFileDescriptionFD(dupFD uintptr, dupFlags int, leaseFD uintptr) bool {
	leaseFlags, err := unix.FcntlInt(leaseFD, unix.F_GETFL, 0)
	if err != nil {
		return false
	}
	// Open file descriptions share file status flags (including O_NONBLOCK).
	// Any mismatch proves the descriptors refer to separate descriptions.
	if dupFlags != leaseFlags {
		return false
	}
	if same, known := kcmpSameFileFn(dupFD, leaseFD); known {
		return same
	}
	return sameOpenFileDescByAppendProbe(dupFD, dupFlags, leaseFD, leaseFlags)
}

func sameOpenFileDescByAppendProbe(dupFD uintptr, dupFlags int, leaseFD uintptr, leaseFlags int) bool {
	// Promote only leases pipes, FIFOs and sockets, where O_APPEND has no I/O
	// effect yet resides on the shared open file description.
	toggled := dupFlags ^ unix.O_APPEND
	if _, err := unix.FcntlInt(dupFD, unix.F_SETFL, toggled); err != nil {
		return false
	}
	defer func() {
		_, _ = unix.FcntlInt(dupFD, unix.F_SETFL, dupFlags)
	}()
	dupAfter, err := unix.FcntlInt(dupFD, unix.F_GETFL, 0)
	if err != nil || (dupAfter^dupFlags)&unix.O_APPEND == 0 {
		return false
	}
	leaseAfter, err := unix.FcntlInt(leaseFD, unix.F_GETFL, 0)
	if err != nil {
		return false
	}
	return (leaseAfter^leaseFlags)&unix.O_APPEND != 0
}

func withLeaseFD(lease *nonblockLease, fn func(uintptr)) {
	for _, entry := range lease.entries {
		if tryFileControl(entry.pf, fn) {
			return
		}
	}
	for _, orig := range lease.origs {
		if tryFileControl(orig, fn) {
			return
		}
	}
}

func tryFileControl(f *os.File, fn func(uintptr)) bool {
	if f == nil {
		return false
	}
	sc, err := f.SyscallConn()
	if err != nil {
		return false
	}
	return sc.Control(fn) == nil
}

func (l *nonblockLease) addOrig(orig *os.File) {
	if orig == nil || slices.Contains(l.origs, orig) {
		return
	}
	l.origs = append(l.origs, orig)
}

func (l *nonblockLease) removeEntry(target *nonblockLeaseEntry) {
	for i, entry := range l.entries {
		if entry != target {
			continue
		}
		last := len(l.entries) - 1
		l.entries[i] = l.entries[last]
		l.entries[last] = nil
		l.entries = l.entries[:last]
		return
	}
}

func removeLeaseLocked(key openDescKey, target *nonblockLease) {
	leases := nonblockLeases[key]
	for i, lease := range leases {
		if lease != target {
			continue
		}
		last := len(leases) - 1
		leases[i] = leases[last]
		leases[last] = nil
		leases = leases[:last]
		if len(leases) == 0 {
			delete(nonblockLeases, key)
		} else {
			nonblockLeases[key] = leases
		}
		return
	}
}

func releaseNonblockLease(key openDescKey, lease *nonblockLease, entry *nonblockLeaseEntry) {
	nonblockMu.Lock()
	defer nonblockMu.Unlock()

	lease.removeEntry(entry)
	lease.refs--
	if lease.refs > 0 {
		return
	}
	removeLeaseLocked(key, lease)
	if !lease.restoreBlocking {
		return
	}
	if restoreBlockingFile(entry.orig) {
		return
	}
	for _, candidate := range lease.origs {
		if candidate != entry.orig && restoreBlockingFile(candidate) {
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
