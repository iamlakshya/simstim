package supply

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// CodeDigestMismatch is the protocol/user error code raised when a runtime file
// fails size, SHA-256 or fs-verity verification (isolation spec 9.3 and 20.5).
const CodeDigestMismatch = "digest_mismatch"

// VerifyMode records which immutability mechanism backed a VerifiedFile.
type VerifyMode string

const (
	// VerifyFSVerity means the descriptor points directly to an fs-verity
	// file in the store verified via FS_IOC_MEASURE_VERITY.
	VerifyFSVerity VerifyMode = "fsverity"
	// VerifySealedMemfd means the descriptor points to an immutable sealed
	// memfd copy whose SHA-256 was verified after sealing.
	VerifySealedMemfd VerifyMode = "memfd"
	// VerifyUnlinkedFile means the descriptor points to an anonymous
	// O_TMPFILE|O_EXCL read-only executable regular file (nlink 0, mode 0500,
	// no open write descriptors) protected by kernel fs-verity or a
	// non-dumpable holder (PR_GET_DUMPABLE == 0) whose SHA-256 was verified
	// after closing the write descriptor. Used when executable memfd creation
	// is blocked (for example vm.memfd_noexec=2) and AllowNonExecMemfd is false.
	VerifyUnlinkedFile VerifyMode = "unlinked"
)

// VerifiedSpec names the expected digests and byte size of one runtime file
// opened from the host store (isolation spec 20.5).
type VerifiedSpec struct {
	Name              string // human-readable label, e.g. "VMM" or "guest kernel"
	HostName          string // optional saved host name for the digest_mismatch error
	SHA256            string // 64-character lowercase hex SHA-256 (required)
	FSVerity          string // optional 64-character lowercase hex fs-verity digest
	Size              int64  // exact expected byte size (> 0)
	NoExec            bool   // true when the file is read-only data (such as a guest kernel), never executed
	AllowNonExecMemfd bool   // true when the caller launches via internal/jail so a sealed MFD_NOEXEC_SEAL memfd can be carried across bwrap and staged inside non-dumpable jail-exec
}

// VerifiedFile is an open, read-only, immutable file descriptor verified
// against a VerifiedSpec via fs-verity, a sealed memfd copy, or a verified
// unlinked regular file.
type VerifiedFile struct {
	File   *os.File
	Mode   VerifyMode
	Digest string
	Size   int64
}

// Close closes the underlying descriptor. Safe on nil receivers.
func (v *VerifiedFile) Close() error {
	if v == nil || v.File == nil {
		return nil
	}
	err := v.File.Close()
	v.File = nil
	if err != nil {
		return fmt.Errorf("supply: close verified file: %w", err)
	}
	return nil
}

// DigestMismatchError reports that a runtime file failed size, SHA-256 or
// fs-verity verification (isolation spec 9.3 and 20.5).
type DigestMismatchError struct {
	Code   string
	Name   string
	Host   string
	Detail string
	Msg    string
	Hint   string
}

func (e *DigestMismatchError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("%s: %s (%s). Try: %s", e.Code, e.Msg, e.Detail, e.Hint)
	}
	return fmt.Sprintf("%s: %s. Try: %s", e.Code, e.Msg, e.Hint)
}

// OpenReadOnlyNoFollow opens path through os.Root with O_RDONLY, O_NOFOLLOW
// and O_NONBLOCK (on Unix) and verifies it is a regular file before clearing
// O_NONBLOCK. The supervisor uses it to pass read-only disks (tools, rootfs
// image and agents disk) to the VMM by descriptor so a rename in the store
// after the open changes nothing (isolation spec 20.5).
func OpenReadOnlyNoFollow(path string) (*os.File, error) {
	f, _, err := openReadOnlyNoFollowStat(path)
	return f, err
}

// OpenRootReadOnlyNoFollow opens name inside root with O_RDONLY, O_NOFOLLOW
// and O_NONBLOCK (on Unix), verifies that the opened descriptor is a regular
// file, and clears O_NONBLOCK before returning.
func OpenRootReadOnlyNoFollow(root *os.Root, name string) (*os.File, error) {
	f, _, err := openRootReadOnlyNoFollowStat(root, name, name)
	return f, err
}

func openReadOnlyNoFollowStat(path string) (*os.File, os.FileInfo, error) {
	clean := filepath.Clean(path)
	if clean == "" || !filepath.IsAbs(clean) {
		return nil, nil, fmt.Errorf("supply: %q must be an absolute path. Try: pass an absolute runtime path", path)
	}
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, nil, fmt.Errorf("supply: open directory for %s: %w", clean, err)
	}
	defer func() { _ = root.Close() }()

	return openRootReadOnlyNoFollowStat(root, filepath.Base(clean), clean)
}

func openRootReadOnlyNoFollowStat(root *os.Root, name, label string) (*os.File, os.FileInfo, error) {
	f, err := openRootNoFollow(root, name)
	if err != nil {
		return nil, nil, fmt.Errorf("supply: open %s: %w", label, err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("supply: stat %s: %w", label, err)
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("supply: %s is not a regular file", label)
	}
	if err := clearNonBlock(f); err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("supply: configure %s: %w", label, err)
	}
	return f, fi, nil
}

// IsDigestMismatch reports whether err wraps a DigestMismatchError.
func IsDigestMismatch(err error) bool {
	var dm *DigestMismatchError
	return errors.As(err, &dm)
}

func shortHex(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
