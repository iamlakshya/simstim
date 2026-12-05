//go:build linux

package supply

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/supply/digest"
)

// OpenVerified opens path from the host store with os.Root and O_RDONLY|O_NOFOLLOW
// and returns an immutable verified file descriptor suitable for execve or read
// via /proc/self/fd/<n> (isolation spec 20.5):
//
//  1. fs-verity path: calls FS_IOC_MEASURE_VERITY. When enabled and
//     spec.FSVerity is set, compares the measured digest against spec.FSVerity
//     and returns the store descriptor directly (the kernel forbids writes and
//     verifies every page read).
//  2. Sealed copy path: otherwise copies at most spec.Size+1 bytes into a
//     memfd_create file (passing MFD_EXEC for executable files or
//     MFD_NOEXEC_SEAL for non-executable data on Linux 6.3+, with fallback to
//     MFD_CLOEXEC|MFD_ALLOW_SEALING on older kernels), refuses any file even
//     one byte longer or shorter with digest_mismatch, seals it with
//     F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE|F_SEAL_SEAL, hashes from offset 0,
//     and verifies SHA-256 against spec.SHA256.
//  3. Unlinked executable fallback: when spec.NoExec is false and the kernel
//     blocks executable memfds (for example vm.memfd_noexec=2), copies into an
//     unlinked mode-0500 read-only regular file on an executable filesystem
//     (zero open write descriptors, nlink == 0) and verifies SHA-256 after
//     unlinking and closing the write descriptor.
func OpenVerified(path string, spec VerifiedSpec) (*VerifiedFile, error) {
	return openVerifiedWith(path, spec, fsverityOps)
}

type verifiedCopyOps struct {
	memfdCreate  func(name string, flags int) (int, error)
	fstatfsFlags func(fd int) (int64, error)
	fallbackDirs func(storePath string) []string
}

func defaultVerifiedCopyOps() verifiedCopyOps {
	return verifiedCopyOps{
		memfdCreate:  unix.MemfdCreate,
		fstatfsFlags: fdStatfsFlags,
		fallbackDirs: execFallbackDirs,
	}
}

func openVerifiedWith(path string, rawSpec VerifiedSpec, ops fsverityIOOps) (*VerifiedFile, error) {
	return openVerifiedWithCopyOps(path, rawSpec, ops, defaultVerifiedCopyOps())
}

func openVerifiedWithCopyOps(path string, rawSpec VerifiedSpec, ops fsverityIOOps, copyOps verifiedCopyOps) (*VerifiedFile, error) {
	spec, err := validateVerifiedSpec(rawSpec)
	if err != nil {
		return nil, err
	}
	f, err := OpenReadOnlyNoFollow(path)
	if err != nil {
		return nil, err
	}

	// Step 2: fs-verity path when the file has fs-verity enabled.
	if spec.FSVerity != "" && ops.measure != nil {
		measured, merr := ops.measure(f.Fd())
		if merr == nil {
			fi, serr := f.Stat()
			if serr != nil {
				_ = f.Close()
				return nil, fmt.Errorf("supply: stat verified file %s: %w", path, serr)
			}
			if !strings.EqualFold(measured, spec.FSVerity) {
				_ = f.Close()
				return nil, newDigestMismatchError(spec, fmt.Sprintf("fs-verity digest %s differs from expected %s", shortHex(measured), shortHex(spec.FSVerity)))
			}
			if fi.Size() != spec.Size {
				_ = f.Close()
				return nil, newDigestMismatchError(spec, fmt.Sprintf("size %d differs from expected %d", fi.Size(), spec.Size))
			}
			return &VerifiedFile{
				File:   f,
				Mode:   VerifyFSVerity,
				Digest: strings.ToLower(measured),
				Size:   fi.Size(),
			}, nil
		}
		if !errors.Is(merr, ErrNoFSVerity) {
			_ = f.Close()
			return nil, fmt.Errorf("supply: measure fs-verity on %s: %w", path, merr)
		}
	}

	// Step 3-4: sealed memfd copy path (or unlinked executable fallback when
	// kernel policy blocks executable memfds).
	return copyToVerifiedCopy(f, path, spec, copyOps)
}

func copyToVerifiedCopy(src *os.File, storePath string, spec VerifiedSpec, copyOps verifiedCopyOps) (*VerifiedFile, error) {
	defer func() { _ = src.Close() }()

	memName := sanitizeMemfdName(spec.Name)
	memCreate := copyOps.memfdCreate
	if memCreate == nil {
		memCreate = unix.MemfdCreate
	}
	mfd, needFallback, err := createVerifiedMemfd(memName, spec.NoExec, memCreate)
	if err != nil {
		return nil, err
	}
	if needFallback {
		return copyToVerifiedUnlinkedFile(src, storePath, spec, copyOps)
	}
	keep := false
	defer func() {
		if !keep {
			_ = mfd.Close()
		}
	}()

	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("supply: rewind %s: %w", spec.Name, err)
	}

	// Copy at most spec.Size+1 bytes so an oversized file fails closed with
	// digest_mismatch without reading unbounded data into memory (spec 20.5).
	n, err := io.Copy(mfd, io.LimitReader(src, spec.Size+1))
	if err != nil {
		return nil, fmt.Errorf("supply: copy %s into sealed memfd: %w", spec.Name, err)
	}
	if n > spec.Size {
		return nil, newDigestMismatchError(spec, fmt.Sprintf("file exceeds expected size of %d bytes", spec.Size))
	}
	if n != spec.Size {
		return nil, newDigestMismatchError(spec, fmt.Sprintf("file size %d differs from expected %d bytes", n, spec.Size))
	}

	// Seal before hashing so no writer can mutate bytes between hash and exec.
	const allSeals = unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_WRITE | unix.F_SEAL_SEAL
	if _, err := unix.FcntlInt(mfd.Fd(), unix.F_ADD_SEALS, allSeals); err != nil {
		return nil, fmt.Errorf("supply: seal memfd for %s: %w", spec.Name, err)
	}

	gotHex, err := hashAndRewindVerified(mfd, spec)
	if err != nil {
		return nil, err
	}

	keep = true
	return &VerifiedFile{
		File:   mfd,
		Mode:   VerifySealedMemfd,
		Digest: gotHex,
		Size:   n,
	}, nil
}

func createVerifiedMemfd(memName string, noExec bool, memCreate func(string, int) (int, error)) (mfd *os.File, needFallback bool, err error) {
	const baseFlags = unix.MFD_CLOEXEC | unix.MFD_ALLOW_SEALING
	if noExec {
		fd, cerr := memCreate(memName, baseFlags|unix.MFD_NOEXEC_SEAL)
		if errors.Is(cerr, unix.EINVAL) {
			fd, cerr = memCreate(memName, baseFlags)
		}
		if cerr != nil {
			return nil, false, fmt.Errorf("supply: memfd_create(%s): %w", memName, cerr)
		}
		return os.NewFile(uintptr(fd), memName), false, nil
	}

	fd, cerr := memCreate(memName, baseFlags|unix.MFD_EXEC)
	if errors.Is(cerr, unix.EINVAL) {
		fd, cerr = memCreate(memName, baseFlags)
	}
	if cerr != nil {
		if errors.Is(cerr, unix.EACCES) || errors.Is(cerr, unix.EPERM) {
			return nil, true, nil
		}
		return nil, false, fmt.Errorf("supply: memfd_create(%s): %w", memName, cerr)
	}
	var st unix.Stat_t
	if serr := unix.Fstat(fd, &st); serr != nil {
		_ = unix.Close(fd)
		return nil, false, fmt.Errorf("supply: stat memfd(%s): %w", memName, serr)
	}
	if st.Mode&0o111 == 0 {
		_ = unix.Close(fd)
		return nil, true, nil
	}
	return os.NewFile(uintptr(fd), memName), false, nil
}

func hashAndRewindVerified(f *os.File, spec VerifiedSpec) (string, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("supply: rewind verified copy for %s: %w", spec.Name, err)
	}
	h := sha256.New()
	hashed, err := io.Copy(h, f)
	if err != nil {
		return "", fmt.Errorf("supply: hash verified copy for %s: %w", spec.Name, err)
	}
	if hashed != spec.Size {
		return "", newDigestMismatchError(spec, fmt.Sprintf("verified copy size %d differs from expected %d bytes", hashed, spec.Size))
	}
	gotHex := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(gotHex, spec.SHA256) {
		return "", newDigestMismatchError(spec, fmt.Sprintf("SHA-256 %s differs from expected %s", shortHex(gotHex), shortHex(spec.SHA256)))
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("supply: rewind verified copy for %s: %w", spec.Name, err)
	}
	return gotHex, nil
}

func sanitizeMemfdName(name string) string {
	var b strings.Builder
	b.WriteString("runtime-")
	for i := range len(name) {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		} else if c == ' ' {
			b.WriteByte('-')
		}
		if b.Len() >= 48 {
			break
		}
	}
	if b.Len() == len("runtime-") {
		b.WriteString("file")
	}
	return b.String()
}

func newDigestMismatchError(spec VerifiedSpec, detail string) *DigestMismatchError {
	label := strings.TrimSpace(spec.Name)
	if label == "" {
		label = "runtime file"
	}
	host := strings.TrimSpace(spec.HostName)
	msg := "the " + label + " does not match the digest in this client"
	hint := brand.Name + " host upgrade <host>"
	if host != "" {
		msg = "the " + label + " on " + host + " does not match the digest in this client"
		hint = brand.Name + " host upgrade " + safeHostHint(host)
	}
	return &DigestMismatchError{
		Code:   CodeDigestMismatch,
		Name:   label,
		Host:   host,
		Detail: detail,
		Msg:    msg,
		Hint:   hint,
	}
}

func safeHostHint(s string) string {
	if s == "" || s[0] == '-' {
		return "<host>"
	}
	for i := range len(s) {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':'
		if !ok {
			return "<host>"
		}
	}
	return s
}

// validateVerifiedSpec normalises and validates spec before opening any file.
func validateVerifiedSpec(spec VerifiedSpec) (VerifiedSpec, error) {
	spec.SHA256 = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(spec.SHA256), "sha256:"))
	if !digest.IsLowerSHA256Hex(spec.SHA256) {
		return VerifiedSpec{}, fmt.Errorf("supply: invalid SHA-256 for %q. Try: update the client", spec.Name)
	}
	if spec.Size <= 0 {
		return VerifiedSpec{}, fmt.Errorf("supply: invalid expected size %d for %q. Try: update the client", spec.Size, spec.Name)
	}
	if strings.TrimSpace(spec.FSVerity) != "" {
		spec.FSVerity = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(spec.FSVerity), "sha256:"))
		if !digest.IsLowerSHA256Hex(spec.FSVerity) {
			return VerifiedSpec{}, fmt.Errorf("supply: invalid fs-verity digest for %q. Try: update the client", spec.Name)
		}
	}
	return spec, nil
}
