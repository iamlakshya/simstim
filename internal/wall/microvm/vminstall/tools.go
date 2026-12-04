package vminstall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

const maxToolsExt4Bytes = 256 << 20 // 256 MiB ceiling for fallback ext4 tools image

// toolsBuildFallbackTimeout bounds mkfs.erofs when callers pass a context
// without a deadline (test hook).
var toolsBuildFallbackTimeout = 2 * time.Minute

// beforeBuildToolsHook is called right before snapshotting/building inside
// EnsureToolsImage; nil in production, set in concurrency tests.
var beforeBuildToolsHook func(outPath string)

// ToolsBuildOptions configures BuildToolsImage and EnsureToolsImageForHelper.
// Zero fields use defaults.
type ToolsBuildOptions struct {
	Dir               string // destination directory for EnsureToolsImageForHelper; defaults to paths.ToolsImagesDir()
	MkfsErofs         string // path to mkfs.erofs; defaults to exec.LookPath("mkfs.erofs")
	AllowExt4Fallback bool   // when true and mkfs.erofs is absent or unusable, build ext4 via pure-Go hcsshim tar2ext4
	ShadowVT          string // optional path to shadow-vt binary installed at /bin/<vtName>
	VTName            string // basename under /bin/ when ShadowVT is set; defaults to brand.VTBinary
	NoAutoShadowVT    bool   // when true, EnsureToolsImageForHelper does not auto-discover sibling shadow-vt
	Epoch             int64  // SOURCE_DATE_EPOCH timestamp for deterministic filesystem metadata
}

// BuildToolsImage builds a deterministic read-only EROFS (or ext4 fallback via
// pure-Go hcsshim tar2ext4 when opts.AllowExt4Fallback is true and mkfs.erofs
// is absent) tools image containing helperBin at /init and the empty mountpoint
// directories of spec 20.1, pads it to a 4096-byte multiple, and appends a raw
// SHA-256 dm-verity Merkle tree (no verity superblock, 32-zero-byte salt).
func BuildToolsImage(ctx context.Context, helperBin, outPath string, opts ToolsBuildOptions) (microvm.ToolsRecord, error) {
	if helperBin == "" {
		return microvm.ToolsRecord{}, microvm.HintError("tools image requires a static Linux helper binary", "Build ./cmd/host with CGO_ENABLED=0.")
	}
	opts, err := normalizeToolsBuildOptions(helperBin, opts, false)
	if err != nil {
		return microvm.ToolsRecord{}, err
	}
	helperSnap, vtSnap, err := snapshotToolsBuildInputs(ctx, helperBin, opts)
	if err != nil {
		return microvm.ToolsRecord{}, err
	}
	defer helperSnap.close()
	defer vtSnap.close()
	return buildToolsImageFromSnapshots(ctx, helperSnap, vtSnap, outPath, opts)
}

func snapshotToolsBuildInputs(ctx context.Context, helperBin string, opts ToolsBuildOptions) (helperSnap, vtSnap *toolsInputSnapshot, err error) {
	helperSnap, err = snapshotToolsInput(ctx, helperBin)
	if err != nil {
		return nil, nil, wrapToolsInputReadErr("host helper", err)
	}
	if opts.ShadowVT != "" {
		vtSnap, err = snapshotToolsInput(ctx, opts.ShadowVT)
		if err != nil {
			helperSnap.close()
			return nil, nil, wrapToolsInputReadErr("shadow terminal", err)
		}
	}
	return helperSnap, vtSnap, nil
}

func buildToolsImageFromSnapshots(ctx context.Context, helperSnap, vtSnap *toolsInputSnapshot, outPath string, opts ToolsBuildOptions) (microvm.ToolsRecord, error) {
	mkfsBin, explicitMkfs, fsType, err := resolveToolsFormatter(opts)
	if err != nil {
		return microvm.ToolsRecord{}, err
	}
	cleanOut := filepath.Clean(outPath)
	dir := filepath.Dir(cleanOut)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return microvm.ToolsRecord{}, microvm.HintWrap(fmt.Sprintf("create microvm tools image folder %s", dir), err, fmt.Sprintf("Check permissions and free disk space under %s.", dir))
	}
	tmp, err := os.CreateTemp(dir, ".tools-*.erofs")
	if err != nil {
		return microvm.ToolsRecord{}, microvm.HintWrap(fmt.Sprintf("create temporary microvm tools image in %s", dir), err, fmt.Sprintf("Check permissions and free disk space under %s.", dir))
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	fsType, err = formatToolsImage(ctx, mkfsBin, explicitMkfs, fsType, helperSnap, vtSnap, opts, tmpPath, dir)
	if err != nil {
		return microvm.ToolsRecord{}, err
	}
	vi, err := supply.AppendRawVerity(tmpPath)
	if err != nil {
		return microvm.ToolsRecord{}, microvm.HintWrap("append dm-verity hash tree to microvm tools image", err, fmt.Sprintf("Check free disk space under %s and retry.", dir))
	}
	//nolint:gosec // G302: read-only tools image, mode 0444 per spec 20.1
	if err := os.Chmod(tmpPath, 0o444); err != nil {
		return microvm.ToolsRecord{}, microvm.HintWrap(fmt.Sprintf("set permissions on microvm tools image %s", cleanOut), err, fmt.Sprintf("Check directory permissions under %s.", dir))
	}
	if err := os.Rename(tmpPath, cleanOut); err != nil {
		return microvm.ToolsRecord{}, microvm.HintWrap(fmt.Sprintf("install microvm tools image %s", cleanOut), err, fmt.Sprintf("Check permissions and free disk space under %s.", dir))
	}
	cleanup = false
	vtSHA := ""
	if vtSnap != nil {
		vtSHA = vtSnap.sha256
	}
	return microvm.ToolsRecord{
		Path:           cleanOut,
		SHA256:         vi.SHA256,
		Size:           vi.Size,
		RootHash:       vi.RootHash,
		Salt:           vi.Salt,
		DataBlocks:     vi.DataBlocks,
		FSType:         fsType,
		HelperSHA256:   helperSnap.sha256,
		ShadowVTSHA256: vtSHA,
		VTName:         opts.VTName,
		Epoch:          opts.Epoch,
	}, nil
}

func resolveToolsFormatter(opts ToolsBuildOptions) (mkfsBin string, explicitMkfs bool, fsType string, err error) {
	mkfsBin = opts.MkfsErofs
	explicitMkfs = mkfsBin != ""
	fsType = "erofs"
	if !explicitMkfs {
		var lookErr error
		mkfsBin, lookErr = exec.LookPath("mkfs.erofs")
		if lookErr != nil {
			if !opts.AllowExt4Fallback {
				return "", false, "", microvm.HintError("mkfs.erofs is not installed", "Install erofs-utils (for example, sudo apt-get install -y erofs-utils).")
			}
			fsType = "ext4"
		}
	}
	return mkfsBin, explicitMkfs, fsType, nil
}

func formatToolsImage(
	ctx context.Context,
	mkfsBin string,
	explicitMkfs bool,
	fsType string,
	helperSnap, vtSnap *toolsInputSnapshot,
	opts ToolsBuildOptions,
	tmpPath, dir string,
) (string, error) {
	if fsType == "ext4" {
		if err := buildToolsExt4FromSnapshots(ctx, helperSnap, vtSnap, opts.VTName, opts.Epoch, tmpPath); err != nil {
			return "", withToolsTryHint(err, dir)
		}
		return "ext4", nil
	}
	erofsErr := buildToolsEROFSFromSnapshots(ctx, mkfsBin, helperSnap, vtSnap, opts.VTName, opts.Epoch, tmpPath)
	if erofsErr == nil {
		return "erofs", nil
	}
	if ctx.Err() != nil {
		return "", erofsErr
	}
	if !opts.AllowExt4Fallback || explicitMkfs {
		return "", withToolsTryHint(erofsErr, dir)
	}
	if ext4Err := buildToolsExt4FromSnapshots(ctx, helperSnap, vtSnap, opts.VTName, opts.Epoch, tmpPath); ext4Err != nil {
		if ctx.Err() != nil {
			return "", ext4Err
		}
		return "", fmt.Errorf("build microvm tools image failed (mkfs.erofs: %w; ext4 fallback: %w). Try: %s", erofsErr, ext4Err, fmt.Sprintf("Install erofs-utils 1.8+ and check free disk space under %s.", dir))
	}
	return "ext4", nil
}

// EnsureToolsImageForHelper verifies or builds the content-addressed dm-verity
// tools image keyed by every content-changing build input under opts.Dir
// (defaulting to paths.ToolsImagesDir()). When opts.ShadowVT is empty and
// opts.NoAutoShadowVT is false, a sibling shadow-vt binary next to helperBin
// is included automatically. Parallel launches for the same inputs serialise
// on a lock so the image is built once.
func EnsureToolsImageForHelper(ctx context.Context, helperBin string, opts ToolsBuildOptions) (microvm.ToolsRecord, error) {
	if helperBin == "" {
		return microvm.ToolsRecord{}, microvm.HintError("microvm tools image requires the running host helper binary path", fmt.Sprintf("Reinstall the host helper with %s host upgrade.", brand.Name))
	}
	opts, err := normalizeToolsBuildOptions(helperBin, opts, true)
	if err != nil {
		return microvm.ToolsRecord{}, err
	}
	helperSHA, vtSHA, err := hashToolsBuildInputs(ctx, helperBin, opts)
	if err != nil {
		return microvm.ToolsRecord{}, err
	}
	outPath := microvm.ToolsImagePathForInputs(opts.Dir, helperSHA, vtSHA, opts.VTName, opts.Epoch)
	return ensureToolsImageWithDigests(ctx, helperBin, helperSHA, vtSHA, outPath, opts)
}

// EnsureToolsImage verifies or builds outPath and its sidecar metadata file
// (outPath + ".json") for helperBin under a per-image file lock so parallel
// callers build it once. An existing tools image is reused only when its
// recorded helper digest, optional shadow-vt digest, filesystem format, name,
// epoch, file SHA-256 and appended dm-verity Merkle tree all verify cleanly;
// otherwise it is rebuilt atomically.
func EnsureToolsImage(ctx context.Context, helperBin, outPath string, opts ToolsBuildOptions) (microvm.ToolsRecord, error) {
	if helperBin == "" {
		return microvm.ToolsRecord{}, microvm.HintError("tools image requires a static Linux helper binary", "Build ./cmd/host with CGO_ENABLED=0.")
	}
	opts, err := normalizeToolsBuildOptions(helperBin, opts, false)
	if err != nil {
		return microvm.ToolsRecord{}, err
	}
	helperSHA, vtSHA, err := hashToolsBuildInputs(ctx, helperBin, opts)
	if err != nil {
		return microvm.ToolsRecord{}, err
	}
	return ensureToolsImageWithDigests(ctx, helperBin, helperSHA, vtSHA, outPath, opts)
}

func hashToolsBuildInputs(ctx context.Context, helperBin string, opts ToolsBuildOptions) (helperSHA, vtSHA string, err error) {
	helperSHA, err = hashToolsInput(ctx, helperBin)
	if err != nil {
		return "", "", wrapToolsInputReadErr("host helper", err)
	}
	if opts.ShadowVT != "" {
		vtSHA, err = hashToolsInput(ctx, opts.ShadowVT)
		if err != nil {
			return "", "", wrapToolsInputReadErr("shadow terminal", err)
		}
	}
	return helperSHA, vtSHA, nil
}

func ensureToolsImageWithDigests(ctx context.Context, helperBin, helperSHA, vtSHA, outPath string, opts ToolsBuildOptions) (microvm.ToolsRecord, error) {
	cleanOut := filepath.Clean(outPath)
	metaPath := cleanOut + ".json"
	lockPath := cleanOut + ".lock"
	dir := filepath.Dir(cleanOut)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return microvm.ToolsRecord{}, microvm.HintWrap(fmt.Sprintf("create microvm tools image folder %s", dir), err, fmt.Sprintf("Check permissions and free disk space under %s.", dir))
	}

	unlockSH, err := wall.LockFile(ctx, lockPath, false)
	if err != nil {
		return microvm.ToolsRecord{}, err
	}
	if rec, ok := loadVerifiedToolsRecord(cleanOut, metaPath, helperSHA, vtSHA, opts); ok {
		unlockSH()
		return rec, nil
	}
	unlockSH()

	unlockEX, err := wall.LockFile(ctx, lockPath, true)
	if err != nil {
		return microvm.ToolsRecord{}, err
	}
	defer unlockEX()

	if rec, ok := loadVerifiedToolsRecord(cleanOut, metaPath, helperSHA, vtSHA, opts); ok {
		return rec, nil
	}
	if beforeBuildToolsHook != nil {
		beforeBuildToolsHook(cleanOut)
	}
	helperSnap, vtSnap, err := snapshotToolsBuildInputs(ctx, helperBin, opts)
	if err != nil {
		return microvm.ToolsRecord{}, err
	}
	defer helperSnap.close()
	defer vtSnap.close()
	if !strings.EqualFold(helperSnap.sha256, helperSHA) {
		return microvm.ToolsRecord{}, microvm.HintError(fmt.Sprintf("host helper %s changed while preparing microvm tools image (was %s, now %s)", helperBin, helperSHA, helperSnap.sha256), "Retry the operation.")
	}
	if vtSnap != nil && !strings.EqualFold(vtSnap.sha256, vtSHA) {
		return microvm.ToolsRecord{}, microvm.HintError(fmt.Sprintf("shadow terminal %s changed while preparing microvm tools image (was %s, now %s)", opts.ShadowVT, vtSHA, vtSnap.sha256), "Retry the operation.")
	}

	rec, err := buildToolsImageFromSnapshots(ctx, helperSnap, vtSnap, cleanOut, opts)
	if err != nil {
		return microvm.ToolsRecord{}, err
	}
	if err := wall.WriteJSONAtomic(metaPath, rec, 0o600); err != nil {
		return microvm.ToolsRecord{}, microvm.HintWrap(fmt.Sprintf("write microvm tools image metadata %s", metaPath), err, fmt.Sprintf("Check permissions and free disk space under %s.", dir))
	}
	return rec, nil
}

func loadVerifiedToolsRecord(toolsPath, metaPath, wantHelperSHA, wantVTSHA string, opts ToolsBuildOptions) (microvm.ToolsRecord, bool) {
	b, err := microvm.ReadBoundedMetadataFile(metaPath)
	if err != nil {
		return microvm.ToolsRecord{}, false
	}
	var rec microvm.ToolsRecord
	if json.Unmarshal(b, &rec) != nil {
		return microvm.ToolsRecord{}, false
	}
	if rec.RootHash == "" || rec.DataBlocks == 0 || rec.SHA256 == "" || rec.HelperSHA256 == "" {
		return microvm.ToolsRecord{}, false
	}
	if !strings.EqualFold(rec.HelperSHA256, wantHelperSHA) || !strings.EqualFold(rec.ShadowVTSHA256, wantVTSHA) {
		return microvm.ToolsRecord{}, false
	}
	if rec.Epoch != opts.Epoch {
		return microvm.ToolsRecord{}, false
	}
	wantVTName := ""
	if wantVTSHA != "" {
		wantVTName = opts.VTName
	}
	if rec.VTName != wantVTName {
		return microvm.ToolsRecord{}, false
	}
	rec.Path = toolsPath
	dv := rec.DiskVerity()
	if microvm.ValidateVerityDisk("tools", dv) != nil {
		return microvm.ToolsRecord{}, false
	}
	requireEROFS := !opts.AllowExt4Fallback || opts.MkfsErofs != ""
	if requireEROFS && microvm.ToolsFSType(dv) != "erofs" {
		return microvm.ToolsRecord{}, false
	}
	vi, err := supply.VerifyRawVerity(toolsPath, rec.DataBlocks, rec.RootHash)
	if err != nil {
		return microvm.ToolsRecord{}, false
	}
	if !strings.EqualFold(vi.SHA256, rec.SHA256) {
		return microvm.ToolsRecord{}, false
	}
	return rec, true
}

func withToolsTryHint(err error, dir string) error {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "Try:") {
		return err
	}
	return fmt.Errorf("%w. Try: %s", err, fmt.Sprintf("Check free disk space and permissions under %s, or reinstall the host helper.", dir))
}
