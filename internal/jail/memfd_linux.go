//go:build linux

package jail

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	maxStagedExecBytes = 256 << 20 // 256 MiB ceiling for staged VMM / helper binaries
	fsVerityVersion    = 1
	fsVerityBlockSize  = 4096
)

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
	if _, err := unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, requiredMemfdSeals); err != nil {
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

func enableFSVerityFD(fd uintptr) error {
	arg := unix.FsverityEnableArg{
		Version:        fsVerityVersion,
		Hash_algorithm: unix.FS_VERITY_HASH_ALG_SHA256,
		Block_size:     fsVerityBlockSize,
	}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, fd, uintptr(unix.FS_IOC_ENABLE_VERITY), uintptr(unsafe.Pointer(&arg))) //nolint:gosec // Linux FS_IOC_ENABLE_VERITY ioctl requires a pointer to unix.FsverityEnableArg
	runtime.KeepAlive(&arg)
	if errno != 0 {
		return errno
	}
	return nil
}

func hasFSVerityFD(fd uintptr) bool {
	const hdrSize = 4
	const digestBytes = 32
	var buf [hdrSize + digestBytes]byte
	binary.LittleEndian.PutUint16(buf[2:4], digestBytes)
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, fd, uintptr(unix.FS_IOC_MEASURE_VERITY), uintptr(unsafe.Pointer(&buf[0]))) //nolint:gosec // Linux FS_IOC_MEASURE_VERITY ioctl requires a pointer to struct fsverity_digest buffer
	runtime.KeepAlive(&buf)
	if errno != 0 {
		return false
	}
	alg := binary.LittleEndian.Uint16(buf[0:2])
	sz := binary.LittleEndian.Uint16(buf[2:4])
	return alg == unix.FS_VERITY_HASH_ALG_SHA256 && sz == digestBytes
}

func isUnsupportedFSVerityErr(err error) bool {
	return errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.ENOTTY) ||
		errors.Is(err, unix.EINVAL) ||
		errors.Is(err, unix.ENOSYS) ||
		errors.Is(err, unix.EROFS)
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

// createAnonymousFile creates an anonymous regular file inside dirfd using
// O_TMPFILE|O_EXCL. No directory entry is ever created (nlink == 0) and
// O_EXCL forbids linkat(2). Callers must additionally require kernel fs-verity
// on the staged inode or a non-dumpable process (PR_GET_DUMPABLE == 0) from
// before creation until exec.
func createAnonymousFile(dirfd int, mode uint32) (int, error) {
	wfd, err := unix.Openat(dirfd, ".", unix.O_RDWR|unix.O_TMPFILE|unix.O_EXCL|unix.O_CLOEXEC, mode)
	if err != nil {
		return -1, fmt.Errorf("openat O_TMPFILE|O_EXCL: %w", err)
	}
	return wfd, nil
}

func isOTmpfileUnsupported(err error) bool {
	return errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EISDIR) || errors.Is(err, unix.EINVAL)
}

func hashAndSizeFD(src *os.File) (int64, string, error) {
	var srcSt unix.Stat_t
	if err := unix.Fstat(int(src.Fd()), &srcSt); err != nil {
		return 0, "", fmt.Errorf("jail: stat executable memfd: %w", err)
	}
	if srcSt.Mode&unix.S_IFMT != unix.S_IFREG || srcSt.Size <= 0 || srcSt.Size > maxStagedExecBytes {
		return 0, "", fmt.Errorf("jail: executable memfd has unsupported type or size (%d bytes). Try: verify the runtime binary with host upgrade", srcSt.Size)
	}
	h := sha256.New()
	n, err := io.Copy(h, io.NewSectionReader(src, 0, srcSt.Size))
	if err != nil {
		return 0, "", fmt.Errorf("jail: hash executable memfd: %w", err)
	}
	if n != srcSt.Size {
		return 0, "", fmt.Errorf("jail: short read hashing executable memfd (%d of %d bytes)", n, srcSt.Size)
	}
	return srcSt.Size, hex.EncodeToString(h.Sum(nil)), nil
}
