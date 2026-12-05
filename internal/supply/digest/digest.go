// Package digest provides SHA-256 hex format validation and file hashing
// helpers shared across supply-chain, image and launcher code without pulling
// in signing or protocol dependencies.
package digest

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math"
)

// IsLowerSHA256Hex reports whether s is strictly 64 lower-case hex characters
// (isolation spec 21.9).
func IsLowerSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isHex := c >= 'a' && c <= 'f'
		if !isDigit && !isHex {
			return false
		}
	}
	return true
}

// FileSHA256 returns the lowercase SHA-256 hex digest and exact byte size of
// regular file path. On Unix it opens with O_NONBLOCK before checking
// Mode().IsRegular() so FIFOs and device nodes never block or stream forever,
// and bounds hashing to the file's stated size.
func FileSHA256(path string) (string, int64, error) {
	f, size, err := openRegularFile(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	if size < 0 {
		return "", 0, fmt.Errorf("supply: invalid size %d for %s. Try: replace it with a regular file and retry", size, path)
	}
	readLimit := int64(math.MaxInt64)
	if size < math.MaxInt64 {
		readLimit = size + 1
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, readLimit))
	if err != nil {
		return "", 0, fmt.Errorf("supply: hash %s: %w", path, err)
	}
	if n != size {
		return "", 0, fmt.Errorf("supply: %s changed size while hashing (expected %d bytes, read %d). Try: retry after writes to the file finish", path, size, n)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
