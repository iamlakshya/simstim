//go:build linux

package jail

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const maxStagedExecBytes = 256 << 20 // 256 MiB ceiling for staged VMM / helper binaries

var (
	bwrapMemfdMu    sync.Mutex
	bwrapMemfdCache = map[string]bool{}
)

func defaultBwrapMemfdExec(ctx context.Context, bwrapPath string) bool {
	if ctx.Err() != nil {
		return false
	}
	if bwrapPath == "" {
		p, err := exec.LookPath("bwrap")
		if err != nil || p == "" {
			return false
		}
		bwrapPath = p
	}
	bwrapMemfdMu.Lock()
	if cached, ok := bwrapMemfdCache[bwrapPath]; ok {
		bwrapMemfdMu.Unlock()
		return cached
	}
	bwrapMemfdMu.Unlock()

	// Probe with an independent timeout so a caller's tight deadline cannot
	// poison the process-wide cache.
	ok := probeBwrapMemfdExec(context.WithoutCancel(ctx), bwrapPath)

	bwrapMemfdMu.Lock()
	bwrapMemfdCache[bwrapPath] = ok
	bwrapMemfdMu.Unlock()
	return ok
}

// probeBwrapMemfdExec checks whether bwrapPath can execve a sealed executable
// memfd via /proc/self/fd/3. Ubuntu 25.04+/26.04 ship the bwrap-userns-restrict
// AppArmor profile whose "allow pix /**" rule does not match the "/" path
// AppArmor computes for MNT_INTERNAL memfd dentries, returning EACCES.
//
// The probe puts a shebang pointing at a guaranteed-missing interpreter into a
// sealed memfd: when the kernel and AppArmor allow memfd exec, execve reaches
// binfmt_script and fails with ENOENT ("No such file or directory"); when
// AppArmor or vm.memfd_noexec blocks memfd exec, execve fails with EACCES
// ("Permission denied").
func probeBwrapMemfdExec(ctx context.Context, bwrapPath string) bool {
	const baseFlags = unix.MFD_CLOEXEC | unix.MFD_ALLOW_SEALING
	fd, err := unix.MemfdCreate("jail-memfd-probe", baseFlags|unix.MFD_EXEC)
	if errors.Is(err, unix.EINVAL) {
		fd, err = unix.MemfdCreate("jail-memfd-probe", baseFlags)
	}
	if err != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), "jail-memfd-probe")
	defer func() { _ = f.Close() }()

	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil || st.Mode&0o111 == 0 {
		return false
	}
	if _, err := io.WriteString(f, "#!/nonexistent-jail-memfd-probe\n"); err != nil {
		return false
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return false
	}
	const allSeals = unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_WRITE | unix.F_SEAL_SEAL
	if _, err := unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, allSeals); err != nil {
		return false
	}

	tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(tctx, bwrapPath,
		"--unshare-user",
		"--unshare-pid",
		"--unshare-net",
		"--unshare-ipc",
		"--unshare-uts",
		"--unshare-cgroup-try",
		"--cap-drop", "ALL",
		"--die-with-parent",
		"--new-session",
		"--proc", "/proc",
		"--tmpfs", "/tmp",
		"--", "/proc/self/fd/3",
	)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.ExtraFiles = []*os.File{f}
	cmd.WaitDelay = time.Second
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	_ = cmd.Run()

	out := stderr.String()
	return strings.Contains(out, "No such file or directory") && !strings.Contains(out, "Permission denied")
}

func procFDTargetIndex(targetPath string, files []*os.File) (int, bool) {
	fdNum, ok := parseProcFDNumber(targetPath)
	if !ok {
		return 0, false
	}
	idx := fdNum - 3
	if idx < 0 || idx >= len(files) || files[idx] == nil {
		return 0, false
	}
	return idx, true
}

func parseProcFDNumber(p string) (int, bool) {
	if !isProcFDPath(p) {
		return 0, false
	}
	raw := strings.TrimPrefix(p, "/proc/self/fd/")
	n, err := strconv.Atoi(raw)
	if err != nil || n < 3 || "/proc/self/fd/"+strconv.Itoa(n) != p {
		return 0, false
	}
	return n, true
}

func isMemfdFile(f *os.File) bool {
	if f == nil {
		return false
	}
	target, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(f.Fd())))
	return err == nil && strings.HasPrefix(target, "/memfd:")
}

func isFileExecutable(f *os.File) bool {
	if f == nil {
		return false
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return false
	}
	return st.Mode&0o111 != 0
}

func fdStatfsFlags(fd int) (int64, error) {
	var st unix.Statfs_t
	if err := unix.Fstatfs(fd, &st); err != nil {
		return 0, fmt.Errorf("fstatfs: %w", err)
	}
	return st.Flags, nil
}

func defaultExecTempDirs() []string {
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
	name := ".jail-exec-" + hex.EncodeToString(rnd[:])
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

// stageUnlinkedExecFromFD copies the verified bytes of src (via pread, leaving
// src's file offset untouched) into an unlinked, mode-0500 read-only regular
// file on the first writable non-noexec directory in dirs, with zero open write
// descriptors so execve("/proc/self/fd/<n>") works under bwrap-userns-restrict
// and vm.memfd_noexec.
func stageUnlinkedExecFromFD(src *os.File, dirs []string, statfsFn func(int) (int64, error)) (*os.File, error) {
	var srcSt unix.Stat_t
	if err := unix.Fstat(int(src.Fd()), &srcSt); err != nil {
		return nil, fmt.Errorf("jail: stat executable memfd: %w", err)
	}
	if srcSt.Mode&unix.S_IFMT != unix.S_IFREG || srcSt.Size <= 0 || srcSt.Size > maxStagedExecBytes {
		return nil, fmt.Errorf("jail: executable memfd has unsupported type or size (%d bytes). Try: verify the runtime binary with host upgrade", srcSt.Size)
	}
	if statfsFn == nil {
		statfsFn = fdStatfsFlags
	}

	var reasons []string
	for _, dir := range dirs {
		rf, reason, err := tryStageExecInDir(src, srcSt.Size, dir, statfsFn)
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
	return nil, fmt.Errorf("jail: cannot stage executable copy of memfd binary because memfd exec is blocked and no writable executable temporary directory is available (%s). Try: set TMPDIR to a writable directory not mounted noexec, or enable fs-verity on the runtime store", detail)
}

func tryStageExecInDir(src *os.File, size int64, dir string, statfsFn func(int) (int64, error)) (*os.File, string, error) {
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

	wf := os.NewFile(uintptr(wfd), "jail-exec-write")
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
	if err := unix.Fchmod(int(wf.Fd()), 0o500); err != nil {
		return nil, fmt.Sprintf("%s: chmod: %v", dir, err), nil
	}
	var wst unix.Stat_t
	if err := unix.Fstat(int(wf.Fd()), &wst); err != nil {
		return nil, fmt.Sprintf("%s: fstat write fd: %v", dir, err), nil
	}
	if wst.Nlink != 0 || wst.Mode&unix.S_IFMT != unix.S_IFREG || wst.Mode&0o777 != 0o500 || wst.Size != size {
		return nil, "", fmt.Errorf("jail: staged executable failed metadata check (nlink=%d mode=0%o size=%d)", wst.Nlink, wst.Mode, wst.Size)
	}

	rfd, err := unix.Open(fmt.Sprintf("/proc/self/fd/%d", wf.Fd()), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	closeWF()
	if err != nil {
		return nil, fmt.Sprintf("%s: reopen read-only: %v", dir, err), nil
	}
	rf := os.NewFile(uintptr(rfd), "jail-exec-staged")
	var rst unix.Stat_t
	if err := unix.Fstat(int(rf.Fd()), &rst); err != nil {
		_ = rf.Close()
		return nil, "", fmt.Errorf("jail: fstat read-only staged executable: %w", err)
	}
	if rst.Dev != wst.Dev || rst.Ino != wst.Ino || rst.Nlink != 0 || rst.Mode&unix.S_IFMT != unix.S_IFREG || rst.Mode&0o777 != 0o500 || rst.Size != size {
		_ = rf.Close()
		return nil, "", errors.New("jail: reopened staged executable changed identity or mode")
	}
	return rf, "", nil
}
