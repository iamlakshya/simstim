//go:build linux

package supply

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func processDumpable() (int, error) {
	v, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		return -1, fmt.Errorf("prctl PR_GET_DUMPABLE: %w", err)
	}
	return v, nil
}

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

// createAnonymousExecFile creates an anonymous regular file inside dirfd using
// O_TMPFILE|O_EXCL:
//   - No directory entry ever exists (nlink == 0 from creation), so a same-UID
//     process watching the directory cannot race an unlink and retain a writer.
//   - O_EXCL forbids linkat(2) from ever attaching a path name to the inode.
//
// Because Linux allows a same-UID owner to chmod an inode through a dumpable
// process's /proc/<pid>/fd/<n>, callers must additionally require either
// kernel-enforced fs-verity on the staged inode or a non-dumpable process
// (PR_GET_DUMPABLE == 0) from before creation until exec.
func createAnonymousExecFile(dirfd int, mode uint32) (int, error) {
	wfd, err := unix.Openat(dirfd, ".", unix.O_RDWR|unix.O_TMPFILE|unix.O_EXCL|unix.O_CLOEXEC, mode)
	if err != nil {
		return -1, fmt.Errorf("openat O_TMPFILE|O_EXCL: %w", err)
	}
	return wfd, nil
}

func isOTmpfileUnsupported(err error) bool {
	return errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EISDIR) || errors.Is(err, unix.EINVAL)
}

func isRetryableDirWriteError(err error) bool {
	return errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT) || errors.Is(err, unix.EFBIG)
}

func copyToVerifiedUnlinkedFile(src *os.File, storePath string, spec VerifiedSpec, ops fsverityIOOps, copyOps verifiedCopyOps) (*VerifiedFile, error) {
	statfsFn := copyOps.fstatfsFlags
	if statfsFn == nil {
		statfsFn = fdStatfsFlags
	}
	dirsFn := copyOps.fallbackDirs
	if dirsFn == nil {
		dirsFn = execFallbackDirs
	}
	openTmpFn := copyOps.openTmpfile
	if openTmpFn == nil {
		openTmpFn = createAnonymousExecFile
	}
	getDumpable := copyOps.getDumpable
	if getDumpable == nil {
		getDumpable = processDumpable
	}
	dumpable, dumpErr := getDumpable()
	nonDumpable := dumpErr == nil && dumpable == 0
	dirs := dirsFn(storePath)

	var reasons []string
	for _, dir := range dirs {
		vf, retryReason, err := tryStageVerifiedUnlinkedInDir(src, dir, spec, nonDumpable, getDumpable, ops, statfsFn, openTmpFn)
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
	return nil, fmt.Errorf("supply: cannot safely stage executable copy of %s because executable memfd is blocked and no directory provided an immutable or non-dumpable O_TMPFILE copy (%s). Try: enable fs-verity on the runtime store, stage inside a non-dumpable process (PR_SET_DUMPABLE=0), or set vm.memfd_noexec=1", spec.Name, detail)
}

func openVerifiedStageWriteFD(
	dir string,
	nonDumpable bool,
	statfsFn func(int) (int64, error),
	openTmpFn func(int, uint32) (int, error),
) (*os.File, string) {
	dirfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Sprintf("%s: %v", dir, err)
	}
	flags, err := statfsFn(dirfd)
	if err != nil {
		_ = unix.Close(dirfd)
		return nil, fmt.Sprintf("%s: statfs: %v", dir, err)
	}
	if flags&unix.ST_NOEXEC != 0 {
		_ = unix.Close(dirfd)
		return nil, dir + ": mounted noexec"
	}

	initMode := uint32(0o500)
	if !nonDumpable {
		// FS_IOC_ENABLE_VERITY requires owner write permission on the inode;
		// without non-dumpable isolation we only accept the file if fs-verity
		// succeeds, which atomically fails with ETXTBSY if any writer remains.
		initMode = 0o700
	}
	wfd, err := openTmpFn(dirfd, initMode)
	_ = unix.Close(dirfd)
	if err != nil {
		if isOTmpfileUnsupported(err) {
			return nil, dir + ": O_TMPFILE unsupported"
		}
		return nil, fmt.Sprintf("%s: %v", dir, err)
	}

	wf := os.NewFile(uintptr(wfd), "verified-exec-write")
	wflags, err := statfsFn(int(wf.Fd()))
	if err != nil {
		_ = wf.Close()
		return nil, fmt.Sprintf("%s: statfs file: %v", dir, err)
	}
	if wflags&unix.ST_NOEXEC != 0 {
		_ = wf.Close()
		return nil, dir + ": mounted noexec"
	}
	return wf, ""
}

func tryStageVerifiedUnlinkedInDir(
	src *os.File,
	dir string,
	spec VerifiedSpec,
	nonDumpable bool,
	getDumpable func() (int, error),
	ops fsverityIOOps,
	statfsFn func(int) (int64, error),
	openTmpFn func(int, uint32) (int, error),
) (*VerifiedFile, string, error) {
	wf, retryReason := openVerifiedStageWriteFD(dir, nonDumpable, statfsFn, openTmpFn)
	if wf == nil {
		return nil, retryReason, nil
	}
	closeWF := func() {
		if wf != nil {
			_ = wf.Close()
			wf = nil
		}
	}
	defer closeWF()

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

	var wst unix.Stat_t
	if err := unix.Fstat(int(wf.Fd()), &wst); err != nil {
		return nil, fmt.Sprintf("%s: fstat write fd: %v", dir, err), nil
	}
	if wst.Nlink != 0 || wst.Mode&unix.S_IFMT != unix.S_IFREG || wst.Size != spec.Size {
		return nil, "", fmt.Errorf("supply: staged executable for %s failed metadata check (nlink=%d mode=0%o size=%d)", spec.Name, wst.Nlink, wst.Mode, wst.Size)
	}

	// Reopen read-only via /proc/self/fd/<wfd> and close our write descriptor
	// immediately so i_writecount drops to 0 before fs-verity and hashing.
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

	verityEnabled, err := enableStagedFSVerity(rf, spec, nonDumpable, ops)
	if err != nil {
		return nil, "", err
	}
	if !verityEnabled {
		if !nonDumpable {
			return nil, dir + ": fs-verity unsupported in dumpable process", nil
		}
		if dval, derr := getDumpable(); derr != nil || dval != 0 {
			return nil, "", fmt.Errorf("supply: process became dumpable while staging %s. Try: keep PR_SET_DUMPABLE=0 or enable fs-verity", spec.Name)
		}
	}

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

// enableStagedFSVerity tries to enable kernel fs-verity on rf (an O_RDONLY
// anonymous O_TMPFILE descriptor with zero writers open from this process) and
// always restores mode 0500 afterwards. ETXTBSY (an attacker holding an open
// writer) fails closed immediately.
func enableStagedFSVerity(rf *os.File, spec VerifiedSpec, nonDumpable bool, ops fsverityIOOps) (bool, error) {
	if ops.enable == nil {
		if err := unix.Fchmod(int(rf.Fd()), 0o500); err != nil {
			return false, fmt.Errorf("supply: chmod staged executable for %s: %w", spec.Name, err)
		}
		return false, nil
	}
	if nonDumpable {
		// Temporarily allow owner write bit only while PR_GET_DUMPABLE == 0 so
		// FS_IOC_ENABLE_VERITY can run; always restore 0500 right after.
		if err := unix.Fchmod(int(rf.Fd()), 0o700); err != nil {
			return false, fmt.Errorf("supply: prepare mode for fs-verity on %s: %w", spec.Name, err)
		}
	}
	ioctlErr := ops.enable(rf.Fd())
	if chmodErr := unix.Fchmod(int(rf.Fd()), 0o500); chmodErr != nil {
		return false, fmt.Errorf("supply: restore mode 0500 on staged %s: %w", spec.Name, chmodErr)
	}
	if ioctlErr == nil || errors.Is(ioctlErr, unix.EEXIST) {
		if spec.FSVerity != "" && ops.measure != nil {
			measured, merr := ops.measure(rf.Fd())
			if merr != nil {
				return false, fmt.Errorf("supply: measure fs-verity on staged %s: %w", spec.Name, merr)
			}
			if !strings.EqualFold(measured, spec.FSVerity) {
				return false, newDigestMismatchError(spec, fmt.Sprintf("staged fs-verity digest %s differs from expected %s", shortHex(measured), shortHex(spec.FSVerity)))
			}
		}
		return true, nil
	}
	if errors.Is(ioctlErr, unix.ETXTBSY) {
		return false, fmt.Errorf("supply: refusing staged executable for %s because another writer held the file during fs-verity enable. Try: inspect same-user processes on this host", spec.Name)
	}
	if isUnsupportedFSVerityErr(ioctlErr) {
		return false, nil
	}
	return false, fmt.Errorf("supply: enable fs-verity on staged %s: %w", spec.Name, ioctlErr)
}
