package microvm

import (
	"math"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/supply"
)

func TestCmdlineConstantsMatchSupply(t *testing.T) {
	if ZeroSaltHex != supply.ZeroSaltHex {
		t.Fatalf("ZeroSaltHex = %q, want %q", ZeroSaltHex, supply.ZeroSaltHex)
	}
	if verityBlockBytes != supply.VerityBlockBytes {
		t.Fatalf("verityBlockBytes = %d, want %d", verityBlockBytes, supply.VerityBlockBytes)
	}
}

func TestValidateVerityDiskRejectsOverflowAndUnknownFSType(t *testing.T) {
	validHash := strings.Repeat("a", 64)
	base := DiskVerity{
		Path:       "/var/lib/tools.erofs",
		RootHash:   validHash,
		DataBlocks: 16,
	}
	if err := ValidateVerityDisk("tools", base); err != nil {
		t.Fatalf("valid disk failed: %v", err)
	}

	// Overflowing DataBlocks (1<<61 * 8 == 0 in uint64, and MaxUint64) must fail.
	for _, blocks := range []uint64{0, 1 << 61, maxVerityDataBlocks + 1, math.MaxUint64} {
		d := base
		d.DataBlocks = blocks
		d.HasSuperblock = true
		if err := ValidateVerityDisk("tools", d); err == nil || !strings.Contains(err.Error(), "Try:") {
			t.Errorf("ValidateVerityDisk(DataBlocks=%d) = %v, want error with Try hint", blocks, err)
		}
	}

	// Unknown explicit FSType must fail.
	badFS := base
	badFS.FSType = "btrfs"
	if err := ValidateVerityDisk("tools", badFS); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("ValidateVerityDisk(FSType=btrfs) = %v, want error with Try hint", err)
	}

	// BuildKernelCmdline propagates ValidateVerityDisk errors.
	if _, err := BuildKernelCmdline(CmdlineConfig{Tools: badFS}); err == nil {
		t.Fatal("BuildKernelCmdline accepted unsupported FSType")
	}
}

func TestIsHex64RemainsStrict(t *testing.T) {
	valid := strings.Repeat("a", 64)
	if !IsHex64(valid) {
		t.Fatal("IsHex64 rejected valid 64-hex string")
	}
	for _, bad := range []string{
		"",
		"sha256:" + valid,
		" " + valid,
		valid + "\n",
		strings.Repeat("g", 64),
		strings.Repeat("a", 63),
	} {
		if IsHex64(bad) {
			t.Errorf("IsHex64(%q) = true, want false", bad)
		}
	}
}

func TestCheckSafePathAndToken(t *testing.T) {
	for _, bad := range []string{"", "relative/path", "/tmp/a,b", "/tmp/a;b", "/tmp/a\nb"} {
		if err := CheckSafePath("disk", bad); err == nil || !strings.Contains(err.Error(), "Try:") {
			t.Errorf("CheckSafePath(%q) = %v, want error with Try hint", bad, err)
		}
	}
	for _, bad := range []string{"", "a b", "a;b", "a|b", "a&b"} {
		if err := CheckSafeToken("arg", bad); err == nil || !strings.Contains(err.Error(), "Try:") {
			t.Errorf("CheckSafeToken(%q) = %v, want error with Try hint", bad, err)
		}
	}
}
