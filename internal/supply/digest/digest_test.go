package digest

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsLowerSHA256Hex(t *testing.T) {
	t.Parallel()

	good := strings.Repeat("0123456789abcdef", 4)
	if !IsLowerSHA256Hex(good) {
		t.Fatalf("IsLowerSHA256Hex(%q) = false, want true", good)
	}
	for _, bad := range []string{
		"",
		strings.Repeat("a", 63),
		strings.Repeat("a", 65),
		strings.Repeat("A", 64),
		strings.Repeat("g", 64),
		"sha256:" + strings.Repeat("a", 64),
	} {
		if IsLowerSHA256Hex(bad) {
			t.Errorf("IsLowerSHA256Hex(%q) = true, want false", bad)
		}
	}
}

func TestFileSHA256(t *testing.T) {
	t.Parallel()

	data := []byte("supply-digest-check")
	p := filepath.Join(t.TempDir(), "sample.bin")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	sum, size, err := FileSHA256(p)
	if err != nil {
		t.Fatalf("FileSHA256: %v", err)
	}
	wantSum := sha256.Sum256(data)
	wantHex := hex.EncodeToString(wantSum[:])
	if sum != wantHex || size != int64(len(data)) {
		t.Fatalf("FileSHA256 = (%q, %d), want (%q, %d)", sum, size, wantHex, len(data))
	}
}
