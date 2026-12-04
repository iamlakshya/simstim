package microvm

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supply"
)

// ToolsRecord describes a built dm-verity tools image (spec 20.1).
type ToolsRecord struct {
	Path           string `json:"path"`
	SHA256         string `json:"sha256"`
	Size           int64  `json:"size"`
	RootHash       string `json:"root_hash"`
	Salt           string `json:"salt"`
	DataBlocks     uint64 `json:"data_blocks"`
	FSType         string `json:"fs_type,omitempty"`
	HelperSHA256   string `json:"helper_sha256,omitempty"`
	ShadowVTSHA256 string `json:"shadow_vt_sha256,omitempty"`
	VTName         string `json:"vt_name,omitempty"`
	Epoch          int64  `json:"epoch,omitempty"`
}

// DiskVerity returns the DiskVerity boot descriptor for r.
func (r ToolsRecord) DiskVerity() DiskVerity {
	return DiskVerity{
		Path:          r.Path,
		RootHash:      r.RootHash,
		Salt:          r.Salt,
		DataBlocks:    r.DataBlocks,
		HasSuperblock: false,
		FSType:        r.FSType,
	}
}

// ToolsImageFileName returns the content-addressed tools image filename for
// helperSHA (a 64-character SHA-256 hex digest) with default build inputs.
func ToolsImageFileName(helperSHA string) string {
	return "tools-" + strings.ToLower(strings.TrimSpace(helperSHA)) + ".erofs"
}

// ToolsImageFileNameForInputs returns the content-addressed tools image
// filename keyed on every content-changing build input (helperSHA, optional
// shadow-vt digest and name, and deterministic epoch) so builds with different
// inputs never overwrite each other's verified image.
func ToolsImageFileNameForInputs(helperSHA, vtSHA, vtName string, epoch int64) string {
	cleanHelper := strings.ToLower(strings.TrimSpace(helperSHA))
	cleanVT := strings.ToLower(strings.TrimSpace(vtSHA))
	if cleanVT == "" && epoch == 0 {
		return "tools-" + cleanHelper + ".erofs"
	}
	sum := sha256.Sum256([]byte(cleanVT + "\x00" + vtName + "\x00" + strconv.FormatInt(epoch, 10)))
	return "tools-" + cleanHelper + "-" + hex.EncodeToString(sum[:8]) + ".erofs"
}

// ToolsImagePath returns the content-addressed tools image path for helperSHA
// inside dir (defaulting to paths.ToolsImagesDir() when dir is empty).
func ToolsImagePath(dir, helperSHA string) string {
	if dir == "" {
		dir = paths.ToolsImagesDir()
	}
	return filepath.Join(dir, ToolsImageFileName(helperSHA))
}

// ToolsImagePathForInputs returns the content-addressed tools image path keyed
// on helperSHA, optional shadow-vt digest and name, and epoch inside dir.
func ToolsImagePathForInputs(dir, helperSHA, vtSHA, vtName string, epoch int64) string {
	if dir == "" {
		dir = paths.ToolsImagesDir()
	}
	return filepath.Join(dir, ToolsImageFileNameForInputs(helperSHA, vtSHA, vtName, epoch))
}

// FileSHA256 returns the lowercase hex SHA-256 digest of path via supply.FileDigest.
func FileSHA256(path string) (string, error) {
	got, _, err := supply.FileDigest(path)
	if err != nil {
		return "", fmt.Errorf("sha-256: %w", err)
	}
	return got, nil
}

// VerifyFileSHA256 verifies that path exists as a regular file and its SHA-256
// matches wantHex (case-insensitive).
func VerifyFileSHA256(path, wantHex string) error {
	got, err := FileSHA256(path)
	if err != nil {
		return err
	}
	if !strings.EqualFold(got, wantHex) {
		return fmt.Errorf("%s SHA-256 is %s, want %s. Try: remove the corrupted runtime file and fetch it again", path, got, wantHex)
	}
	return nil
}
