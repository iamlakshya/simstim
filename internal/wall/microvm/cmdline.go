package microvm

import (
	"encoding/base64"
	"fmt"
	"io"
	"math"
	"path/filepath"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/supply"
)

// InitOptions describes the guest wall-init boot flags shared between direct
// microVM supervisors and the root-owned separate-account slot launcher.
type InitOptions struct {
	KeepSystem     bool
	Sudo           bool
	Docker         bool
	GuestHome      string
	WorkspaceGuest string
}

// InitArgs returns the guest kernel command-line arguments passed after `--`
// to wall-init. Flag values are passed as separate tokens without '=' because
// the Linux kernel routes any cmdline token containing '=' into init's envp.
func InitArgs(opts InitOptions) []string {
	args := []string{"wall-init"}
	if opts.KeepSystem {
		args = append(args, "--keep-system")
	}
	if opts.Sudo {
		args = append(args, "--sudo")
	}
	if opts.Docker {
		args = append(args, "--docker")
	}
	if opts.GuestHome != "" && opts.GuestHome != api.DefaultGuestHome {
		args = append(args, "--guest-home-b64", base64.RawURLEncoding.EncodeToString([]byte(opts.GuestHome)))
	}
	if opts.WorkspaceGuest != "" && opts.WorkspaceGuest != "/work" {
		args = append(args, "--workspace-b64", base64.RawURLEncoding.EncodeToString([]byte(opts.WorkspaceGuest)))
	}
	return args
}

// ZeroSaltHex is the 32-zero-byte dm-verity salt shared by the tools image and
// user images (isolation spec 20.1, 20.2, 20.3).
const ZeroSaltHex = supply.ZeroSaltHex

const (
	// DefaultVsockCID is the fixed guest vsock CID (spec 20.3).
	DefaultVsockCID = 3
	// DefaultVsockPort is the port guest init listens on (spec 20.3).
	DefaultVsockPort = 1024
	verityBlockBytes = supply.VerityBlockBytes
	sectorsPerBlock  = verityBlockBytes / 512
	// maxVerityDataBlocks bounds DataBlocks so both dataBlocks*sectorsPerBlock
	// and dataBlocks+1 (for HasSuperblock) never overflow uint64.
	maxVerityDataBlocks = math.MaxUint64 / sectorsPerBlock
)

// DiskVerity describes one read-only dm-verity disk passed to the guest kernel.
type DiskVerity struct {
	Path          string
	RootHash      string
	Salt          string // defaults to ZeroSaltHex
	DataBlocks    uint64
	HasSuperblock bool   // false for tools (tree at DataBlocks), true for hcsshim user image (tree at DataBlocks+1)
	FSType        string // optional: "erofs" (default) or "ext4"; auto-detected from ext4 magic when empty
}

// CmdlineConfig holds the guest kernel command-line inputs shared by every
// KVM microvm driver.
type CmdlineConfig struct {
	Tools         DiskVerity
	Image         *DiskVerity
	SerialConsole bool
	InitArgs      []string
}

// BuildKernelCmdline builds the guest kernel command line from cfg (spec 20.3).
func BuildKernelCmdline(cfg CmdlineConfig) (string, error) {
	if err := ValidateVerityDisk("tools", cfg.Tools); err != nil {
		return "", err
	}
	toolsSalt := cfg.Tools.Salt
	if toolsSalt == "" {
		toolsSalt = ZeroSaltHex
	}
	toolsHashStart := cfg.Tools.DataBlocks
	if cfg.Tools.HasSuperblock {
		toolsHashStart++
	}
	tables := make([]string, 0, 2)
	waitfor := make([]string, 0, 2)
	waitfor = append(waitfor, "/dev/vda")
	tables = append(tables, formatVerityTable("tools", 0, "/dev/vda", cfg.Tools.DataBlocks, toolsHashStart, cfg.Tools.RootHash, toolsSalt))

	if cfg.Image != nil {
		if err := ValidateVerityDisk("image", *cfg.Image); err != nil {
			return "", err
		}
		imgSalt := cfg.Image.Salt
		if imgSalt == "" {
			imgSalt = ZeroSaltHex
		}
		imgHashStart := cfg.Image.DataBlocks
		if cfg.Image.HasSuperblock {
			imgHashStart++
		}
		waitfor = append(waitfor, "/dev/vdb")
		tables = append(tables, formatVerityTable("image", 1, "/dev/vdb", cfg.Image.DataBlocks, imgHashStart, cfg.Image.RootHash, imgSalt))
	}

	initArgs := cfg.InitArgs
	if len(initArgs) == 0 {
		initArgs = []string{"wall-init"}
	}
	for _, a := range initArgs {
		if err := CheckSafeToken("init arg", a); err != nil {
			return "", err
		}
	}

	parts := []string{"ro"}
	if cfg.SerialConsole {
		parts = append(parts, "console=ttyS0")
	} else {
		parts = append(parts, "quiet")
	}
	parts = append(parts,
		"root=/dev/dm-0",
		"rootfstype="+ToolsFSType(cfg.Tools),
		"init=/init",
		"dm-mod.waitfor="+strings.Join(waitfor, ","),
		fmt.Sprintf("dm-mod.create=%q", strings.Join(tables, ";")),
		"--",
	)
	parts = append(parts, initArgs...)
	return strings.Join(parts, " "), nil
}

// ToolsFSType returns "erofs" or "ext4" for the tools disk, auto-detecting
// ext4 magic from d.Path (via non-following regular-file open) when d.FSType
// is unset.
func ToolsFSType(d DiskVerity) string {
	switch d.FSType {
	case "erofs", "ext4":
		return d.FSType
	}
	if d.Path != "" && hasExt4Magic(d.Path) {
		return "ext4"
	}
	return "erofs"
}

func validateToolsFSType(fsType string) error {
	switch fsType {
	case "", "erofs", "ext4":
		return nil
	default:
		return HintError(fmt.Sprintf("unsupported microvm filesystem type %q", fsType), "Use erofs or ext4.")
	}
}

func hasExt4Magic(path string) bool {
	absPath, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return false
	}
	f, err := supply.OpenReadOnlyNoFollow(absPath)
	if err != nil {
		return false
	}
	defer f.Close()
	return hasExt4MagicReader(f)
}

func hasExt4MagicReader(r io.ReaderAt) bool {
	if r == nil {
		return false
	}
	var magic [2]byte
	const ext4MagicOffset = 1024 + 56
	if _, err := r.ReadAt(magic[:], ext4MagicOffset); err != nil {
		return false
	}
	return magic[0] == 0x53 && magic[1] == 0xEF
}

func formatVerityTable(name string, minor int, dev string, dataBlocks, hashStart uint64, rootHash, salt string) string {
	sectors := dataBlocks * sectorsPerBlock
	return fmt.Sprintf(
		"%s,,%d,ro,0 %d verity 1 %s %s %d %d %d %d sha256 %s %s 1 panic_on_corruption",
		name, minor, sectors, dev, dev, verityBlockBytes, verityBlockBytes, dataBlocks, hashStart, strings.ToLower(rootHash), strings.ToLower(salt),
	)
}

// ValidateVerityDisk validates a dm-verity disk descriptor before building
// kernel command-line tables.
func ValidateVerityDisk(label string, d DiskVerity) error {
	if err := CheckSafePath(label+" disk", d.Path); err != nil {
		return err
	}
	if err := validateToolsFSType(d.FSType); err != nil {
		return err
	}
	rebuildHint := "Rebuild or re-pull the " + label + " image."
	if d.DataBlocks == 0 {
		return HintError(label+" verity disk has zero data blocks", rebuildHint)
	}
	if d.DataBlocks > maxVerityDataBlocks {
		return HintError(fmt.Sprintf("%s verity disk data blocks %d exceeds maximum sector count", label, d.DataBlocks), rebuildHint)
	}
	if !IsHex64(d.RootHash) {
		return HintError(fmt.Sprintf("%s verity root hash %q is not 64 hex digits", label, d.RootHash), rebuildHint)
	}
	if d.Salt != "" && !IsHex64(d.Salt) {
		return HintError(fmt.Sprintf("%s verity salt %q is not 64 hex digits", label, d.Salt), "Check the image metadata.")
	}
	return nil
}

// IsHex64 reports whether s is exactly 64 hexadecimal characters.
func IsHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// CheckSafePath validates that p is a non-empty absolute path free of
// characters that could split VMM comma-delimited arguments or JSON/shell text.
func CheckSafePath(label, p string) error {
	if p == "" {
		return HintError(label+" path is empty", "Provide a valid path.")
	}
	if !filepath.IsAbs(p) {
		return HintError(fmt.Sprintf("%s path %q must be absolute", label, p), "Pass an absolute path.")
	}
	if strings.ContainsAny(p, ",;\r\n\x00'\"") {
		return HintError(fmt.Sprintf("%s path %q contains disallowed characters", label, p), "Move the file to a standard path.")
	}
	return nil
}

// CheckSafeToken validates a single kernel command-line / init token.
func CheckSafeToken(label, s string) error {
	if s == "" {
		return HintError("empty "+label, "Pass non-empty arguments.")
	}
	if strings.ContainsAny(s, " \t\r\n\x00'\"`;|&") {
		return HintError(fmt.Sprintf("%s %q contains disallowed whitespace or shell characters", label, s), "Use plain flag tokens.")
	}
	return nil
}
