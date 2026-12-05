//go:build linux

package jail

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

const requiredMemfdSeals = unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_WRITE | unix.F_SEAL_SEAL

// memFileWith creates a sealed, non-executable memfd holding data.
// Every successful return enforces all integrity seals (F_SEAL_SHRINK,
// F_SEAL_GROW, F_SEAL_WRITE, F_SEAL_SEAL, plus F_SEAL_EXEC when
// MFD_NOEXEC_SEAL is supported), verifies active seals with F_GET_SEALS,
// and compares the sealed contents byte-for-byte against data before
// returning. Unsealed memfds and mutable file fallbacks are never returned.
func memFileWith(
	name string,
	data []byte,
	memCreate func(string, int) (int, error),
	beforeSeal func(*os.File),
) (*os.File, error) {
	if memCreate == nil {
		memCreate = unix.MemfdCreate
	}

	usedNoExecSeal := true
	wantSeals := requiredMemfdSeals | unix.F_SEAL_EXEC
	fd, err := memCreate(name, unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_NOEXEC_SEAL)
	if errors.Is(err, unix.EINVAL) {
		usedNoExecSeal = false
		wantSeals = requiredMemfdSeals
		fd, err = memCreate(name, unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	}
	if err != nil {
		return nil, fmt.Errorf("jail: create sealed memfd %s: %w. Try: run on Linux 3.17 or later with memfd sealing enabled", name, err)
	}

	f := os.NewFile(uintptr(fd), name)
	keep := false
	defer func() {
		if !keep {
			_ = f.Close()
		}
	}()

	n, werr := f.Write(data)
	if werr != nil {
		return nil, fmt.Errorf("jail: write memfd %s: %w", name, werr)
	}
	if n != len(data) {
		return nil, fmt.Errorf("jail: short write to memfd %s (%d of %d bytes)", name, n, len(data))
	}
	if beforeSeal != nil {
		beforeSeal(f)
	}

	if _, serr := unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, requiredMemfdSeals); serr != nil {
		return nil, fmt.Errorf("jail: seal memfd %s: %w. Try: run on a Linux kernel with memfd sealing enabled", name, serr)
	}
	gotSeals, gerr := unix.FcntlInt(f.Fd(), unix.F_GET_SEALS, 0)
	if gerr != nil {
		return nil, fmt.Errorf("jail: read seals on memfd %s: %w. Try: run on a Linux kernel with memfd sealing enabled", name, gerr)
	}
	if gotSeals&wantSeals != wantSeals {
		return nil, fmt.Errorf("jail: memfd %s missing required seals (got=0x%x want=0x%x). Try: run on a Linux kernel with memfd sealing enabled", name, gotSeals, wantSeals)
	}
	if usedNoExecSeal {
		var st unix.Stat_t
		if serr := unix.Fstat(int(f.Fd()), &st); serr != nil {
			return nil, fmt.Errorf("jail: stat sealed memfd %s: %w", name, serr)
		}
		if st.Mode&0o111 != 0 {
			return nil, fmt.Errorf("jail: non-executable memfd %s kept execute bits (mode=0%o). Try: check kernel memfd support", name, st.Mode&0o777)
		}
	}

	// Re-read after sealing so any modification by a same-UID /proc writer
	// between Write and F_ADD_SEALS is detected and rejected.
	if _, serr := f.Seek(0, io.SeekStart); serr != nil {
		return nil, fmt.Errorf("jail: rewind sealed memfd %s: %w", name, serr)
	}
	got, rerr := io.ReadAll(io.LimitReader(f, int64(len(data))+1))
	if rerr != nil {
		return nil, fmt.Errorf("jail: verify sealed memfd %s: %w", name, rerr)
	}
	if !bytes.Equal(got, data) {
		return nil, fmt.Errorf("jail: sealed memfd %s contents did not match staged data. Try: retry the operation and inspect same-user processes on this host", name)
	}
	if _, serr := f.Seek(0, io.SeekStart); serr != nil {
		return nil, fmt.Errorf("jail: rewind sealed memfd %s: %w", name, serr)
	}

	keep = true
	return f, nil
}

// verifySealedMemfd verifies that f points to a Linux memfd with all required
// integrity seals (F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE|F_SEAL_SEAL) active.
func verifySealedMemfd(f *os.File) error {
	if !isMemfdFile(f) {
		return errors.New("jail: descriptor is not a memfd. Try: pass a sealed memfd created by internal/supply or internal/jail")
	}
	seals, err := unix.FcntlInt(f.Fd(), unix.F_GET_SEALS, 0)
	if err != nil {
		return fmt.Errorf("jail: read memfd seals: %w. Try: pass a sealed memfd", err)
	}
	if seals&requiredMemfdSeals != requiredMemfdSeals {
		return fmt.Errorf("jail: memfd is missing required integrity seals (got=0x%x want=0x%x). Try: seal the memfd before passing it to jail", seals, requiredMemfdSeals)
	}
	return nil
}
