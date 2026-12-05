//go:build linux

package supply

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func fdStatfsFlags(fd int) (int64, error) {
	var st unix.Statfs_t
	if err := unix.Fstatfs(fd, &st); err != nil {
		return 0, fmt.Errorf("fstatfs: %w", err)
	}
	return st.Flags, nil
}

func execFallbackDirs(storePath string) []string {
	var raw []string
	if td := strings.TrimSpace(os.Getenv("TMPDIR")); td != "" {
		raw = append(raw, td)
	}
	if rd := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); rd != "" {
		raw = append(raw, rd)
	}
	if td := strings.TrimSpace(os.TempDir()); td != "" {
		raw = append(raw, td)
	}
	if storePath != "" {
		raw = append(raw, filepath.Dir(storePath))
	}
	if cd, err := os.UserCacheDir(); err == nil && strings.TrimSpace(cd) != "" {
		raw = append(raw, cd)
	}
	if hd, err := os.UserHomeDir(); err == nil && strings.TrimSpace(hd) != "" {
		raw = append(raw, hd)
	}

	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, d := range raw {
		clean := filepath.Clean(d)
		if !filepath.IsAbs(clean) || seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
	}
	return out
}

func createUnlinkedWritableFile(dirfd int) (int, error) {
	// Prefer O_TMPFILE|O_EXCL so the inode never has a directory entry at all
	// and cannot be linked back into the directory tree.
	wfd, err := unix.Openat(dirfd, ".", unix.O_RDWR|unix.O_TMPFILE|unix.O_EXCL|unix.O_CLOEXEC, 0o600)
	if err == nil {
		return wfd, nil
	}
	if !errors.Is(err, unix.EOPNOTSUPP) && !errors.Is(err, unix.EISDIR) && !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.EACCES) {
		return -1, fmt.Errorf("openat tmpfile: %w", err)
	}
	return createUnlinkedNamedFile(dirfd)
}

func createUnlinkedNamedFile(dirfd int) (int, error) {
	var rnd [12]byte
	if _, rerr := rand.Read(rnd[:]); rerr != nil {
		return -1, fmt.Errorf("random suffix: %w", rerr)
	}
	name := ".verified-exec-" + hex.EncodeToString(rnd[:])
	wfd, err := unix.Openat(dirfd, name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return -1, fmt.Errorf("openat staged file: %w", err)
	}
	if uerr := unix.Unlinkat(dirfd, name, 0); uerr != nil {
		_ = unix.Close(wfd)
		return -1, fmt.Errorf("unlink staged file: %w", uerr)
	}
	return wfd, nil
}

func isRetryableDirWriteError(err error) bool {
	return errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT) || errors.Is(err, unix.EFBIG)
}

func copyToVerifiedUnlinkedFile(src *os.File, storePath string, spec VerifiedSpec, copyOps verifiedCopyOps) (*VerifiedFile, error) {
	statfsFn := copyOps.fstatfsFlags
	if statfsFn == nil {
		statfsFn = fdStatfsFlags
	}
	dirsFn := copyOps.fallbackDirs
	if dirsFn == nil {
		dirsFn = execFallbackDirs
	}
	dirs := dirsFn(storePath)

	var reasons []string
	for _, dir := range dirs {
		vf, retryReason, err := tryStageVerifiedUnlinkedInDir(src, dir, spec, statfsFn)
		if err != nil {
			return nil, err
		}
		if vf != nil {
			return vf, nil
		}
		if retryReason != "" {
			reasons = append(reasons, retryReason)
		}
	}

	detail := "no candidate directories"
	if len(reasons) > 0 {
		detail = strings.Join(reasons, "; ")
	}
	return nil, fmt.Errorf("supply: cannot stage executable copy of %s because executable memfd is blocked and no writable executable temporary directory is available (%s). Try: enable fs-verity on the runtime store, set TMPDIR to a writable directory not mounted noexec, or set vm.memfd_noexec=1", spec.Name, detail)
}

func tryStageVerifiedUnlinkedInDir(src *os.File, dir string, spec VerifiedSpec, statfsFn func(int) (int64, error)) (*VerifiedFile, string, error) {
	dirfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Sprintf("%s: %v", dir, err), nil
	}
	flags, err := statfsFn(dirfd)
	if err != nil {
		_ = unix.Close(dirfd)
		return nil, fmt.Sprintf("%s: statfs: %v", dir, err), nil
	}
	if flags&unix.ST_NOEXEC != 0 {
		_ = unix.Close(dirfd)
		return nil, dir + ": mounted noexec", nil
	}

	wfd, err := createUnlinkedWritableFile(dirfd)
	_ = unix.Close(dirfd)
	if err != nil {
		return nil, fmt.Sprintf("%s: %v", dir, err), nil
	}

	wf := os.NewFile(uintptr(wfd), "verified-exec-write")
	closeWF := func() {
		if wf != nil {
			_ = wf.Close()
			wf = nil
		}
	}
	defer closeWF()

	wflags, err := statfsFn(int(wf.Fd()))
	if err != nil {
		return nil, fmt.Sprintf("%s: statfs file: %v", dir, err), nil
	}
	if wflags&unix.ST_NOEXEC != 0 {
		return nil, dir + ": mounted noexec", nil
	}

	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return nil, "", fmt.Errorf("supply: rewind %s: %w", spec.Name, err)
	}
	n, err := io.Copy(wf, io.LimitReader(src, spec.Size+1))
	if err != nil {
		if isRetryableDirWriteError(err) {
			return nil, fmt.Sprintf("%s: %v", dir, err), nil
		}
		return nil, "", fmt.Errorf("supply: copy %s into unlinked executable file: %w", spec.Name, err)
	}
	if n > spec.Size {
		return nil, "", newDigestMismatchError(spec, fmt.Sprintf("file exceeds expected size of %d bytes", spec.Size))
	}
	if n != spec.Size {
		return nil, "", newDigestMismatchError(spec, fmt.Sprintf("file size %d differs from expected %d bytes", n, spec.Size))
	}

	if err := unix.Fchmod(int(wf.Fd()), 0o500); err != nil {
		return nil, fmt.Sprintf("%s: chmod: %v", dir, err), nil
	}
	var wst unix.Stat_t
	if err := unix.Fstat(int(wf.Fd()), &wst); err != nil {
		return nil, fmt.Sprintf("%s: fstat write fd: %v", dir, err), nil
	}
	if wst.Nlink != 0 || wst.Mode&unix.S_IFMT != unix.S_IFREG || wst.Mode&0o777 != 0o500 || wst.Size != spec.Size {
		return nil, "", fmt.Errorf("supply: staged executable for %s failed metadata check (nlink=%d mode=0%o size=%d)", spec.Name, wst.Nlink, wst.Mode, wst.Size)
	}

	// Reopen read-only via /proc/self/fd/<wfd> and close the write descriptor
	// before hashing so i_writecount drops to 0 (preventing ETXTBSY and any
	// further writes through this process) before we verify the SHA-256.
	rfd, err := unix.Open(fmt.Sprintf("/proc/self/fd/%d", wf.Fd()), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	closeWF()
	if err != nil {
		return nil, fmt.Sprintf("%s: reopen read-only: %v", dir, err), nil
	}
	rf := os.NewFile(uintptr(rfd), "verified-exec")
	keep := false
	defer func() {
		if !keep {
			_ = rf.Close()
		}
	}()

	var rst unix.Stat_t
	if err := unix.Fstat(int(rf.Fd()), &rst); err != nil {
		return nil, "", fmt.Errorf("supply: fstat read-only staged file for %s: %w", spec.Name, err)
	}
	if rst.Dev != wst.Dev || rst.Ino != wst.Ino || rst.Nlink != 0 || rst.Mode&unix.S_IFMT != unix.S_IFREG || rst.Mode&0o777 != 0o500 || rst.Size != spec.Size {
		return nil, "", fmt.Errorf("supply: reopened staged file for %s changed identity or mode", spec.Name)
	}

	gotHex, err := hashAndRewindVerified(rf, spec)
	if err != nil {
		return nil, "", err
	}

	keep = true
	return &VerifiedFile{
		File:   rf,
		Mode:   VerifyUnlinkedFile,
		Digest: gotHex,
		Size:   n,
	}, "", nil
}
