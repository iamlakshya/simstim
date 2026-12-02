package microvm

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestPrepareVerifiedLaunchSniffsExt4FromOpenedFDAndRejectsBadFSType(t *testing.T) {
	dir := t.TempDir()
	ext4Img := filepath.Join(dir, "tools.img")
	buf := make([]byte, 2048)
	buf[1024+56] = 0x53
	buf[1024+57] = 0xEF
	if err := os.WriteFile(ext4Img, buf, 0o444); err != nil {
		t.Fatal(err)
	}

	// openRO opens ext4Img while Tools.Path is a synthetic path that does not exist
	// on disk — proving openReadOnlyDiskFDs sniffs ext4 magic from the opened fd
	// rather than doing a separate bare os.Open(p.Tools.Path).
	openCount := 0
	prep, err := PrepareVerifiedLaunch(VerifyLaunchInput{
		PassDiskFDs: true,
		Tools: DiskVerity{
			Path:       filepath.Join(dir, "virtual-only.img"),
			RootHash:   strings.Repeat("a", 64),
			DataBlocks: 16,
		},
		OpenReadOnly: func(string) (*os.File, error) {
			openCount++
			return os.Open(ext4Img)
		},
	})
	if err != nil {
		t.Fatalf("PrepareVerifiedLaunch: %v", err)
	}
	defer prep.Close()
	if openCount != 1 {
		t.Fatalf("openRO called %d times, want 1", openCount)
	}
	if prep.Tools.FSType != "ext4" {
		t.Fatalf("Tools.FSType = %q, want ext4 sniffed from opened fd", prep.Tools.FSType)
	}
	if prep.Tools.Path != "/proc/self/fd/3" {
		t.Fatalf("Tools.Path = %q, want /proc/self/fd/3", prep.Tools.Path)
	}

	// Unsupported explicit FSType is rejected before opening.
	if _, err := PrepareVerifiedLaunch(VerifyLaunchInput{
		PassDiskFDs: true,
		Tools: DiskVerity{
			Path:       ext4Img,
			RootHash:   strings.Repeat("a", 64),
			DataBlocks: 16,
			FSType:     "xfs",
		},
	}); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("PrepareVerifiedLaunch(FSType=xfs) = %v, want error with Try hint", err)
	}

	// Default OpenReadOnlyNoFollow rejects a symlink tools disk without following it.
	if runtime.GOOS != "windows" {
		link := filepath.Join(dir, "tools-link.img")
		if err := os.Symlink(ext4Img, link); err != nil {
			t.Fatal(err)
		}
		if _, err := PrepareVerifiedLaunch(VerifyLaunchInput{
			PassDiskFDs: true,
			Tools: DiskVerity{
				Path:       link,
				RootHash:   strings.Repeat("a", 64),
				DataBlocks: 16,
			},
		}); err == nil {
			t.Fatal("PrepareVerifiedLaunch accepted symlink tools disk")
		}
	}
}
