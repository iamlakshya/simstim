//go:build linux

package jail

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

type stageExecOps struct {
	statfsFlags  func(int) (int64, error)
	openTmpfile  func(int, uint32) (int, error)
	getDumpable  func() (int, error)
	enableVerity func(uintptr) error
	afterOpenWFD func(wfd int) // optional test hook for attacker simulation
}

func defaultStageExecOps() stageExecOps {
	return stageExecOps{
		statfsFlags:  fdStatfsFlags,
		openTmpfile:  createAnonymousFile,
		getDumpable:  processDumpable,
		enableVerity: enableFSVerityFD,
	}
}

// stageUnlinkedExecFromFD copies the sealed memfd src (via pread, preserving
// src's offset) into an anonymous O_TMPFILE|O_EXCL mode-0500 read-only regular
// file on the first writable non-noexec directory in dirs that provides either
// kernel fs-verity immutability or non-dumpable process isolation
// (PR_GET_DUMPABLE == 0). It closes the write descriptor and verifies identity,
// mode and SHA-256 on the final read-only descriptor before returning.
func stageUnlinkedExecFromFD(
	src *os.File,
	dirs []string,
	wantSize int64,
	wantSHA256 []byte,
	ops stageExecOps,
) (*os.File, error) {
	if err := verifySealedMemfd(src); err != nil {
		return nil, err
	}
	if wantSize <= 0 || len(wantSHA256) == 0 {
		sz, shaHex, err := hashAndSizeFD(src)
		if err != nil {
			return nil, err
		}
		raw, _ := hex.DecodeString(shaHex)
		wantSize, wantSHA256 = sz, raw
	}
	if wantSize <= 0 || wantSize > maxStagedExecBytes {
		return nil, fmt.Errorf("jail: executable memfd has unsupported size (%d bytes). Try: verify the runtime binary with host upgrade", wantSize)
	}
	if ops.statfsFlags == nil {
		ops.statfsFlags = fdStatfsFlags
	}
	if ops.openTmpfile == nil {
		ops.openTmpfile = createAnonymousFile
	}
	if ops.getDumpable == nil {
		ops.getDumpable = processDumpable
	}
	if ops.enableVerity == nil {
		ops.enableVerity = enableFSVerityFD
	}

	dumpable, dumpErr := ops.getDumpable()
	nonDumpable := dumpErr == nil && dumpable == 0

	var reasons []string
	for _, dir := range dirs {
		rf, reason, err := tryStageExecInDir(src, wantSize, wantSHA256, dir, nonDumpable, ops)
		if err != nil {
			return nil, err
		}
		if rf != nil {
			return rf, nil
		}
		if reason != "" {
			reasons = append(reasons, reason)
		}
	}

	detail := "no candidate directories"
	if len(reasons) > 0 {
		detail = strings.Join(reasons, "; ")
	}
	return nil, fmt.Errorf("jail: cannot safely stage executable copy of memfd binary because memfd exec is blocked and no directory provided an immutable or non-dumpable O_TMPFILE copy (%s). Try: set TMPDIR to a local tmpfs/ext4/xfs/btrfs directory not mounted noexec, enable fs-verity on the runtime store, or stage inside non-dumpable jail-exec", detail)
}

func openStageWriteFD(dir string, nonDumpable bool, ops stageExecOps) (*os.File, string) {
	dirfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Sprintf("%s: %v", dir, err)
	}
	flags, err := ops.statfsFlags(dirfd)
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
		initMode = 0o700
	}
	wfd, err := ops.openTmpfile(dirfd, initMode)
	_ = unix.Close(dirfd)
	if err != nil {
		if isOTmpfileUnsupported(err) {
			return nil, dir + ": O_TMPFILE unsupported"
		}
		return nil, fmt.Sprintf("%s: %v", dir, err)
	}
	if ops.afterOpenWFD != nil {
		ops.afterOpenWFD(wfd)
	}

	wf := os.NewFile(uintptr(wfd), "jail-exec-write")
	wflags, err := ops.statfsFlags(int(wf.Fd()))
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

func tryStageExecInDir(
	src *os.File,
	size int64,
	wantSHA256 []byte,
	dir string,
	nonDumpable bool,
	ops stageExecOps,
) (*os.File, string, error) {
	wf, reason := openStageWriteFD(dir, nonDumpable, ops)
	if wf == nil {
		return nil, reason, nil
	}
	closeWF := func() {
		if wf != nil {
			_ = wf.Close()
			wf = nil
		}
	}
	defer closeWF()

	// SectionReader uses pread(2), preserving src's current seek offset.
	n, err := io.Copy(wf, io.NewSectionReader(src, 0, size))
	if err != nil {
		if errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT) || errors.Is(err, unix.EFBIG) {
			return nil, fmt.Sprintf("%s: %v", dir, err), nil
		}
		return nil, "", fmt.Errorf("jail: copy executable memfd into staged file: %w", err)
	}
	if n != size {
		return nil, "", fmt.Errorf("jail: short copy staging executable memfd (%d of %d bytes)", n, size)
	}
	var wst unix.Stat_t
	if err := unix.Fstat(int(wf.Fd()), &wst); err != nil {
		return nil, fmt.Sprintf("%s: fstat write fd: %v", dir, err), nil
	}
	if wst.Nlink != 0 || wst.Mode&unix.S_IFMT != unix.S_IFREG || wst.Size != size {
		return nil, "", fmt.Errorf("jail: staged file failed metadata check (nlink=%d mode=0%o size=%d)", wst.Nlink, wst.Mode, wst.Size)
	}

	rfd, err := unix.Open(fmt.Sprintf("/proc/self/fd/%d", wf.Fd()), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	closeWF()
	if err != nil {
		return nil, fmt.Sprintf("%s: reopen read-only: %v", dir, err), nil
	}
	rf := os.NewFile(uintptr(rfd), "jail-exec-staged")
	keep := false
	defer func() {
		if !keep {
			_ = rf.Close()
		}
	}()

	verityEnabled, err := enableStagedExecVerity(rf, nonDumpable, ops.enableVerity)
	if err != nil {
		return nil, "", err
	}
	if !verityEnabled {
		if !nonDumpable {
			return nil, dir + ": fs-verity unsupported in dumpable process", nil
		}
		if dval, derr := ops.getDumpable(); derr != nil || dval != 0 {
			return nil, "", errors.New("jail: process became dumpable while staging executable. Try: keep PR_SET_DUMPABLE=0 or enable fs-verity")
		}
	}

	if err := verifyStagedExecIdentity(rf, wst, size); err != nil {
		return nil, "", err
	}
	if err := reverifyStagedExecFD(rf, size, wantSHA256); err != nil {
		return nil, "", err
	}
	keep = true
	return rf, "", nil
}

func enableStagedExecVerity(rf *os.File, nonDumpable bool, enableFn func(uintptr) error) (bool, error) {
	if enableFn == nil {
		if err := unix.Fchmod(int(rf.Fd()), 0o500); err != nil {
			return false, fmt.Errorf("jail: chmod staged executable: %w", err)
		}
		return false, nil
	}
	if nonDumpable {
		if err := unix.Fchmod(int(rf.Fd()), 0o700); err != nil {
			return false, fmt.Errorf("jail: prepare staged executable for fs-verity: %w", err)
		}
	}
	ioctlErr := enableFn(rf.Fd())
	if chmodErr := unix.Fchmod(int(rf.Fd()), 0o500); chmodErr != nil {
		return false, fmt.Errorf("jail: restore mode 0500 on staged executable: %w", chmodErr)
	}
	if ioctlErr == nil || errors.Is(ioctlErr, unix.EEXIST) {
		return true, nil
	}
	if errors.Is(ioctlErr, unix.ETXTBSY) {
		return false, errors.New("jail: refusing staged executable because another writer held the file during fs-verity enable. Try: inspect same-user processes on this host")
	}
	if isUnsupportedFSVerityErr(ioctlErr) {
		return false, nil
	}
	return false, fmt.Errorf("jail: enable fs-verity on staged executable: %w", ioctlErr)
}

func verifyStagedExecIdentity(rf *os.File, wst unix.Stat_t, wantSize int64) error {
	var rst unix.Stat_t
	if err := unix.Fstat(int(rf.Fd()), &rst); err != nil {
		return fmt.Errorf("jail: fstat read-only staged executable: %w", err)
	}
	if rst.Dev != wst.Dev || rst.Ino != wst.Ino || rst.Nlink != 0 || rst.Mode&unix.S_IFMT != unix.S_IFREG || rst.Mode&0o777 != 0o500 || rst.Size != wantSize {
		return errors.New("jail: reopened staged executable changed identity or mode")
	}
	return nil
}

func reverifyStagedExecFD(rf *os.File, wantSize int64, wantSHA256 []byte) error {
	var rst unix.Stat_t
	if err := unix.Fstat(int(rf.Fd()), &rst); err != nil {
		return fmt.Errorf("jail: fstat staged executable before exec: %w", err)
	}
	if rst.Nlink != 0 || rst.Mode&unix.S_IFMT != unix.S_IFREG || rst.Mode&0o777 != 0o500 || rst.Size != wantSize {
		return errors.New("jail: staged executable changed identity or mode before exec")
	}
	if _, err := rf.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("jail: rewind staged executable: %w", err)
	}
	gotHash := sha256.New()
	hashed, err := io.Copy(gotHash, rf)
	if err != nil {
		return fmt.Errorf("jail: hash staged executable: %w", err)
	}
	if hashed != wantSize || !bytes.Equal(gotHash.Sum(nil), wantSHA256) {
		return errors.New("jail: staged executable bytes did not match verified source. Try: verify host runtime files with host upgrade")
	}
	if _, err := rf.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("jail: rewind staged executable: %w", err)
	}
	return nil
}
