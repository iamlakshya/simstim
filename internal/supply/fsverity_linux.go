//go:build linux

package supply

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

type fsverityIOOps struct {
	enable  func(fd uintptr) error
	measure func(fd uintptr) (string, error)
}

var fsverityOps = fsverityIOOps{
	enable:  ioctlEnableFSVerity,
	measure: ioctlMeasureFSVerity,
}

func ioctlEnableFSVerity(fd uintptr) error {
	arg := unix.FsverityEnableArg{
		Version:        fsVerityVersion,
		Hash_algorithm: unix.FS_VERITY_HASH_ALG_SHA256,
		Block_size:     FSVerityBlockSize,
	}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, fd, uintptr(unix.FS_IOC_ENABLE_VERITY), uintptr(unsafe.Pointer(&arg))) //nolint:gosec // Linux FS_IOC_ENABLE_VERITY ioctl requires a pointer to unix.FsverityEnableArg
	runtime.KeepAlive(&arg)
	if errno != 0 {
		return errno
	}
	return nil
}

func ioctlMeasureFSVerity(fd uintptr) (string, error) {
	// struct fsverity_digest { u16 digest_algorithm; u16 digest_size; u8 digest[]; }
	const hdrSize = 4
	const digestBytes = 32
	var buf [hdrSize + digestBytes]byte
	binary.LittleEndian.PutUint16(buf[2:4], digestBytes)

	_, _, errno := unix.Syscall(unix.SYS_IOCTL, fd, uintptr(unix.FS_IOC_MEASURE_VERITY), uintptr(unsafe.Pointer(&buf[0]))) //nolint:gosec // Linux FS_IOC_MEASURE_VERITY ioctl requires a pointer to struct fsverity_digest buffer
	runtime.KeepAlive(&buf)
	if errno != 0 {
		if isNoFSVerityErrno(errno) {
			return "", ErrNoFSVerity
		}
		return "", fmt.Errorf("FS_IOC_MEASURE_VERITY: %w", errno)
	}
	alg := binary.LittleEndian.Uint16(buf[0:2])
	sz := binary.LittleEndian.Uint16(buf[2:4])
	if alg != unix.FS_VERITY_HASH_ALG_SHA256 || sz != digestBytes {
		return "", fmt.Errorf("FS_IOC_MEASURE_VERITY returned algorithm=%d size=%d, want SHA-256 (32 bytes)", alg, sz)
	}
	return hex.EncodeToString(buf[hdrSize : hdrSize+digestBytes]), nil
}

// EnableFSVerity enables kernel fs-verity (SHA-256, 4 KiB blocks, no salt) on
// path using an O_RDONLY|O_NOFOLLOW descriptor, then sets finalMode (spec 20.5).
//
// Because FS_IOC_ENABLE_VERITY requires write permission on the inode while
// running on a read-only descriptor, EnableFSVerity temporarily adds the owner
// write bit (0200) if path is already read-only in the store and always restores
// finalMode afterward. If the filesystem does not support fs-verity, the file
// stays unchanged at finalMode and EnableFSVerity returns (false, ErrFSVerityUnsupported).
func EnableFSVerity(path string, finalMode os.FileMode) (bool, error) {
	return enableFSVerityWith(path, finalMode, fsverityOps)
}

func enableFSVerityWith(path string, finalMode os.FileMode, ops fsverityIOOps) (bool, error) {
	clean := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return false, fmt.Errorf("supply: open directory for %s: %w", clean, err)
	}
	defer func() { _ = root.Close() }()

	base := filepath.Base(clean)
	f, err := root.OpenFile(base, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return false, fmt.Errorf("supply: open %s for fs-verity: %w", clean, err)
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return false, fmt.Errorf("supply: stat %s: %w", clean, err)
	}
	if !fi.Mode().IsRegular() {
		return false, fmt.Errorf("supply: %s is not a regular file", clean)
	}

	curPerm := fi.Mode().Perm()
	if curPerm&0o200 == 0 {
		if err := f.Chmod(curPerm | 0o200); err != nil {
			return false, fmt.Errorf("supply: temporarily add owner write bit on %s: %w", clean, err)
		}
	}
	restored := false
	defer func() {
		if !restored && finalMode != 0 {
			_ = f.Chmod(finalMode)
		}
	}()

	ioctlErr := ops.enable(f.Fd())

	if finalMode != 0 {
		if chmodErr := f.Chmod(finalMode); chmodErr != nil {
			return false, fmt.Errorf("supply: set mode %04o on %s: %w", finalMode, clean, chmodErr)
		}
		restored = true
	}

	if ioctlErr == nil || errors.Is(ioctlErr, unix.EEXIST) {
		return true, nil
	}
	if isUnsupportedFSVerityErr(ioctlErr) {
		return false, ErrFSVerityUnsupported
	}
	return false, fmt.Errorf("supply: enable fs-verity on %s: %w", clean, ioctlErr)
}

// MeasureFSVerity reads the kernel fs-verity SHA-256 digest of an open file.
// It returns ErrNoFSVerity when the file does not have fs-verity enabled.
func MeasureFSVerity(f *os.File) (string, error) {
	if f == nil {
		return "", ErrNoFSVerity
	}
	return fsverityOps.measure(f.Fd())
}

func isNoFSVerityErrno(errno unix.Errno) bool {
	switch errno {
	case unix.ENODATA, unix.ENOTTY, unix.ENOTSUP, unix.EINVAL, unix.ENOSYS:
		return true
	default:
		return false
	}
}

func isUnsupportedFSVerityErr(err error) bool {
	return errors.Is(err, ErrFSVerityUnsupported) ||
		errors.Is(err, unix.ENOTSUP) ||
		errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.ENOTTY) ||
		errors.Is(err, unix.EINVAL) ||
		errors.Is(err, unix.EROFS) ||
		errors.Is(err, unix.EACCES) ||
		errors.Is(err, unix.EPERM) ||
		errors.Is(err, unix.ETXTBSY)
}
