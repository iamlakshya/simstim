package supply

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	// FSVerityBlockSize is the 4 KiB Merkle tree block size used for fs-verity
	// digests across all runtimes (isolation spec 20.5).
	FSVerityBlockSize = 4096
	// fsVerityLogBlockSize is log2(FSVerityBlockSize).
	fsVerityLogBlockSize = 12
	// fsVerityVersion is the Linux fs-verity descriptor format version (1).
	fsVerityVersion = 1
	// fsVerityHashAlgSHA256 matches FS_VERITY_HASH_ALG_SHA256 (1).
	fsVerityHashAlgSHA256 = 1
	// fsVerityDescriptorSize is sizeof(struct fsverity_descriptor) = 256 bytes.
	fsVerityDescriptorSize = 256
)

var (
	// ErrFSVerityUnsupported reports that the host OS or store filesystem does
	// not support enabling fs-verity on the file (spec 20.5: keep file as is).
	ErrFSVerityUnsupported = errors.New("fs-verity is not supported on this filesystem")
	// ErrNoFSVerity reports that a file does not have fs-verity enabled, so the
	// caller must fall back to the sealed memfd copy path (spec 20.5).
	ErrNoFSVerity = errors.New("file does not have fs-verity enabled")
)

// FSVerityDigest computes the Linux kernel fs-verity file digest (SHA-256,
// 4096-byte blocks, no salt) of the stream r and returns its 64-character
// lowercase hex digest and exact byte length. The output matches
// `fsverity digest --hash-alg=sha256 --block-size=4096` (isolation spec 20.5).
func FSVerityDigest(r io.Reader) (string, int64, error) {
	buf := make([]byte, FSVerityBlockSize)
	var total int64
	var level []byte

	for {
		n, err := io.ReadFull(r, buf)
		if n > 0 {
			total += int64(n)
			if n < FSVerityBlockSize {
				clear(buf[n:])
			}
			sum := sha256.Sum256(buf)
			level = append(level, sum[:]...)
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			break
		}
		if err != nil {
			return "", total, fmt.Errorf("supply: read stream for fs-verity digest: %w", err)
		}
	}

	var root [sha256.Size]byte
	if total > 0 {
		for len(level) > sha256.Size {
			next := make([]byte, 0, ((len(level)+FSVerityBlockSize-1)/FSVerityBlockSize)*sha256.Size)
			for off := 0; off < len(level); off += FSVerityBlockSize {
				end := min(off+FSVerityBlockSize, len(level))
				clear(buf)
				copy(buf, level[off:end])
				sum := sha256.Sum256(buf)
				next = append(next, sum[:]...)
			}
			level = next
		}
		copy(root[:], level)
	}

	var desc [fsVerityDescriptorSize]byte
	desc[0] = fsVerityVersion
	desc[1] = fsVerityHashAlgSHA256
	desc[2] = fsVerityLogBlockSize
	desc[3] = 0 // salt_size = 0
	// bytes 4..7: __reserved_0x04 = 0
	binary.LittleEndian.PutUint64(desc[8:16], uint64(total))
	copy(desc[16:16+sha256.Size], root[:])
	// bytes 48..79: zero-padded remainder of root_hash[64]
	// bytes 80..111: salt[32] = 0
	// bytes 112..255: __reserved[144] = 0

	final := sha256.Sum256(desc[:])
	return hex.EncodeToString(final[:]), total, nil
}

// FSVerityDigestBytes returns the SHA-256 / 4 KiB / no-salt fs-verity digest
// of data as a 64-character lowercase hex string.
func FSVerityDigestBytes(data []byte) string {
	d, _, _ := FSVerityDigest(bytes.NewReader(data))
	return d
}

// FileFSVerityDigest computes the SHA-256 / 4 KiB / no-salt fs-verity digest
// and exact byte size of path.
func FileFSVerityDigest(path string) (string, int64, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return "", 0, fmt.Errorf("supply: open %s: %w", path, err)
	}
	defer f.Close()
	d, sz, err := FSVerityDigest(f)
	if err != nil {
		return "", 0, fmt.Errorf("supply: fs-verity digest %s: %w", path, err)
	}
	return d, sz, nil
}
