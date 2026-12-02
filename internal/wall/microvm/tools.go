package microvm

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Microsoft/hcsshim/ext4/tar2ext4"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/wall"
)

const maxToolsExt4Bytes = 256 << 20 // 256 MiB ceiling for fallback ext4 tools image

// beforeBuildToolsHook is called right before BuildToolsImage inside
// EnsureToolsImage; nil in production, set in concurrency tests.
var beforeBuildToolsHook func(outPath string)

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
}

// DiskVerity returns the DiskVerity boot descriptor for r.
func (r ToolsRecord) DiskVerity() DiskVerity {
	return DiskVerity{
		Path:          r.Path,
		RootHash:      r.RootHash,
		DataBlocks:    r.DataBlocks,
		HasSuperblock: false,
		FSType:        r.FSType,
	}
}

// ToolsBuildOptions configures BuildToolsImage and EnsureToolsImageForHelper.
// Zero fields use defaults.
type ToolsBuildOptions struct {
	Dir               string // destination directory for EnsureToolsImageForHelper; defaults to paths.ToolsImagesDir()
	MkfsErofs         string // path to mkfs.erofs; defaults to exec.LookPath("mkfs.erofs")
	AllowExt4Fallback bool   // when true and mkfs.erofs is absent or unusable, build ext4 via pure-Go hcsshim tar2ext4
	ShadowVT          string // optional path to shadow-vt binary installed at /bin/<vtName>
	VTName            string // basename under /bin/ when ShadowVT is set
	NoAutoShadowVT    bool   // when true, EnsureToolsImageForHelper does not auto-discover sibling shadow-vt
	Epoch             int64  // SOURCE_DATE_EPOCH timestamp for deterministic filesystem metadata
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

// BuildToolsImage builds a deterministic read-only EROFS (or ext4 fallback via
// pure-Go hcsshim tar2ext4 when opts.AllowExt4Fallback is true and mkfs.erofs
// is absent) tools image containing helperBin at /init and the empty mountpoint
// directories of spec 20.1, pads it to a 4096-byte multiple, and appends a raw
// SHA-256 dm-verity Merkle tree (no verity superblock, 32-zero-byte salt).
func BuildToolsImage(ctx context.Context, helperBin, outPath string, opts ToolsBuildOptions) (ToolsRecord, error) {
	if helperBin == "" {
		return ToolsRecord{}, errors.New("tools image requires a static Linux helper binary. Try: build ./cmd/host with CGO_ENABLED=0")
	}
	helperSHA, err := FileSHA256(helperBin)
	if err != nil {
		return ToolsRecord{}, fmt.Errorf("read host helper for microvm tools image: %w. Try: check file permissions or reinstall the host helper with host upgrade", err)
	}
	var vtSHA string
	if opts.ShadowVT != "" && opts.VTName != "" {
		vtSHA, err = FileSHA256(opts.ShadowVT)
		if err != nil {
			return ToolsRecord{}, fmt.Errorf("read shadow terminal for microvm tools image: %w. Try: reinstall the host helper with host upgrade", err)
		}
	}
	mkfsBin := opts.MkfsErofs
	explicitMkfs := mkfsBin != ""
	fsType := "erofs"
	if !explicitMkfs {
		var lookErr error
		mkfsBin, lookErr = exec.LookPath("mkfs.erofs")
		if lookErr != nil {
			if !opts.AllowExt4Fallback {
				return ToolsRecord{}, errors.New("mkfs.erofs is not installed. Try: install erofs-utils (for example, sudo apt-get install -y erofs-utils)")
			}
			fsType = "ext4"
		}
	}

	cleanOut := filepath.Clean(outPath)
	dir := filepath.Dir(cleanOut)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return ToolsRecord{}, fmt.Errorf("create microvm tools image folder %s: %w. Try: check permissions and free disk space under %s", dir, err, dir)
	}
	tmp, err := os.CreateTemp(dir, ".tools-*.erofs")
	if err != nil {
		return ToolsRecord{}, fmt.Errorf("create temporary microvm tools image in %s: %w. Try: check permissions and free disk space under %s", dir, err, dir)
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if fsType == "ext4" {
		if err := buildToolsExt4(ctx, helperBin, opts.ShadowVT, opts.VTName, opts.Epoch, tmpPath); err != nil {
			return ToolsRecord{}, withToolsTryHint(err, dir)
		}
	} else {
		erofsErr := buildToolsEROFS(ctx, mkfsBin, helperBin, opts.ShadowVT, opts.VTName, opts.Epoch, tmpPath)
		if erofsErr != nil {
			if !opts.AllowExt4Fallback || explicitMkfs {
				return ToolsRecord{}, withToolsTryHint(erofsErr, dir)
			}
			if ext4Err := buildToolsExt4(ctx, helperBin, opts.ShadowVT, opts.VTName, opts.Epoch, tmpPath); ext4Err != nil {
				return ToolsRecord{}, fmt.Errorf("build microvm tools image failed (mkfs.erofs: %w; ext4 fallback: %w). Try: install erofs-utils 1.8+ and check free disk space under %s", erofsErr, ext4Err, dir)
			}
			fsType = "ext4"
		}
	}
	vi, err := supply.AppendRawVerity(tmpPath)
	if err != nil {
		return ToolsRecord{}, fmt.Errorf("append dm-verity hash tree to microvm tools image: %w. Try: check free disk space under %s and retry", err, dir)
	}
	//nolint:gosec // G302: read-only tools image, mode 0444 per spec 20.1
	if err := os.Chmod(tmpPath, 0o444); err != nil {
		return ToolsRecord{}, fmt.Errorf("set permissions on microvm tools image %s: %w. Try: check directory permissions under %s", cleanOut, err, dir)
	}
	if err := os.Rename(tmpPath, cleanOut); err != nil {
		return ToolsRecord{}, fmt.Errorf("install microvm tools image %s: %w. Try: check permissions and free disk space under %s", cleanOut, err, dir)
	}
	cleanup = false
	return ToolsRecord{
		Path:           cleanOut,
		SHA256:         vi.SHA256,
		Size:           vi.Size,
		RootHash:       vi.RootHash,
		Salt:           vi.Salt,
		DataBlocks:     vi.DataBlocks,
		FSType:         fsType,
		HelperSHA256:   helperSHA,
		ShadowVTSHA256: vtSHA,
	}, nil
}

// EnsureToolsImageForHelper verifies or builds the content-addressed dm-verity
// tools image keyed by helperBin's SHA-256 under opts.Dir (defaulting to
// paths.ToolsImagesDir()). When opts.ShadowVT is empty and opts.NoAutoShadowVT
// is false, a sibling shadow-vt binary next to helperBin is included
// automatically. Parallel launches for the same helper serialise on a lock so
// the image is built once.
func EnsureToolsImageForHelper(ctx context.Context, helperBin string, opts ToolsBuildOptions) (ToolsRecord, error) {
	if helperBin == "" {
		return ToolsRecord{}, errors.New("microvm tools image requires the running host helper binary path. Try: reinstall the host helper with host upgrade")
	}
	helperSHA, err := FileSHA256(helperBin)
	if err != nil {
		return ToolsRecord{}, fmt.Errorf("read host helper for microvm tools image: %w. Try: check file permissions or reinstall the host helper with host upgrade", err)
	}
	if opts.ShadowVT == "" && !opts.NoAutoShadowVT {
		cand := filepath.Join(filepath.Dir(filepath.Clean(helperBin)), brand.VTBinary)
		if fi, serr := os.Stat(cand); serr == nil && !fi.IsDir() {
			opts.ShadowVT = cand
			if opts.VTName == "" {
				opts.VTName = brand.VTBinary
			}
		}
	}
	if opts.ShadowVT != "" && opts.VTName == "" {
		opts.VTName = brand.VTBinary
	}
	var vtSHA string
	if opts.ShadowVT != "" && opts.VTName != "" {
		vtSHA, err = FileSHA256(opts.ShadowVT)
		if err != nil {
			return ToolsRecord{}, fmt.Errorf("read shadow terminal for microvm tools image: %w. Try: reinstall the host helper with host upgrade", err)
		}
	}
	outPath := ToolsImagePathForInputs(opts.Dir, helperSHA, vtSHA, opts.VTName, opts.Epoch)
	return ensureToolsImageWithDigests(ctx, helperBin, helperSHA, vtSHA, outPath, opts)
}

// EnsureToolsImage verifies or builds outPath and its sidecar metadata file
// (outPath + ".json") for helperBin under a per-image file lock so parallel
// callers build it once. An existing tools image is reused only when its
// recorded helper digest, optional shadow-vt digest, file SHA-256 and appended
// dm-verity Merkle tree all verify cleanly; otherwise it is rebuilt atomically.
func EnsureToolsImage(ctx context.Context, helperBin, outPath string, opts ToolsBuildOptions) (ToolsRecord, error) {
	if helperBin == "" {
		return ToolsRecord{}, errors.New("tools image requires a static Linux helper binary. Try: build ./cmd/host with CGO_ENABLED=0")
	}
	helperSHA, err := FileSHA256(helperBin)
	if err != nil {
		return ToolsRecord{}, fmt.Errorf("read host helper for microvm tools image: %w. Try: check file permissions or reinstall the host helper with host upgrade", err)
	}
	var vtSHA string
	if opts.ShadowVT != "" && opts.VTName != "" {
		vtSHA, err = FileSHA256(opts.ShadowVT)
		if err != nil {
			return ToolsRecord{}, fmt.Errorf("read shadow terminal for microvm tools image: %w. Try: reinstall the host helper with host upgrade", err)
		}
	}
	return ensureToolsImageWithDigests(ctx, helperBin, helperSHA, vtSHA, outPath, opts)
}

func ensureToolsImageWithDigests(ctx context.Context, helperBin, helperSHA, vtSHA, outPath string, opts ToolsBuildOptions) (ToolsRecord, error) {
	cleanOut := filepath.Clean(outPath)
	metaPath := cleanOut + ".json"
	lockPath := cleanOut + ".lock"
	dir := filepath.Dir(cleanOut)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return ToolsRecord{}, fmt.Errorf("create microvm tools image folder %s: %w. Try: check permissions and free disk space under %s", dir, err, dir)
	}

	// Fast path under shared lock so parallel launches reuse an existing image concurrently.
	unlockSH, err := wall.LockFile(ctx, lockPath, false)
	if err != nil {
		return ToolsRecord{}, err
	}
	if rec, ok := loadVerifiedToolsRecord(cleanOut, metaPath, helperSHA, vtSHA); ok {
		unlockSH()
		return rec, nil
	}
	unlockSH()

	// Slow path: serialise builds under an exclusive lock and re-check in case
	// another launch finished building while we waited.
	unlockEX, err := wall.LockFile(ctx, lockPath, true)
	if err != nil {
		return ToolsRecord{}, err
	}
	defer unlockEX()

	if rec, ok := loadVerifiedToolsRecord(cleanOut, metaPath, helperSHA, vtSHA); ok {
		return rec, nil
	}
	if beforeBuildToolsHook != nil {
		beforeBuildToolsHook(cleanOut)
	}
	rec, err := BuildToolsImage(ctx, helperBin, cleanOut, opts)
	if err != nil {
		return ToolsRecord{}, err
	}
	if err := wall.WriteJSONAtomic(metaPath, rec, 0o600); err != nil {
		return ToolsRecord{}, fmt.Errorf("write microvm tools image metadata %s: %w. Try: check permissions and free disk space under %s", metaPath, err, dir)
	}
	return rec, nil
}

func loadVerifiedToolsRecord(toolsPath, metaPath, wantHelperSHA, wantVTSHA string) (ToolsRecord, bool) {
	b, err := readBoundedRegularFile(metaPath, maxRuntimeMetadataBytes)
	if err != nil {
		return ToolsRecord{}, false
	}
	var rec ToolsRecord
	if json.Unmarshal(b, &rec) != nil {
		return ToolsRecord{}, false
	}
	if rec.RootHash == "" || rec.DataBlocks == 0 || rec.SHA256 == "" || rec.HelperSHA256 == "" {
		return ToolsRecord{}, false
	}
	if !strings.EqualFold(rec.HelperSHA256, wantHelperSHA) {
		return ToolsRecord{}, false
	}
	if !strings.EqualFold(rec.ShadowVTSHA256, wantVTSHA) {
		return ToolsRecord{}, false
	}
	vi, err := supply.VerifyRawVerity(toolsPath, rec.DataBlocks, rec.RootHash)
	if err != nil {
		return ToolsRecord{}, false
	}
	if !strings.EqualFold(vi.SHA256, rec.SHA256) {
		return ToolsRecord{}, false
	}
	rec.Path = toolsPath
	return rec, true
}

func buildToolsExt4(ctx context.Context, helperBin, vtBin, vtName string, epoch int64, outPath string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("build ext4 tools image: %w", err)
	}
	f, err := os.OpenFile(filepath.Clean(outPath), os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("open temp ext4 tools image: %w", err)
	}
	pr, pw := io.Pipe()
	stopCancel := context.AfterFunc(ctx, func() {
		cerr := ctx.Err()
		_ = pr.CloseWithError(cerr)
		_ = pw.CloseWithError(cerr)
	})
	errCh := make(chan error, 1)
	go func() {
		errCh <- writeToolsTar(ctx, pw, helperBin, vtBin, vtName, epoch)
	}()

	convErr := tar2ext4.Convert(pr, f, tar2ext4.MaximumDiskSize(maxToolsExt4Bytes))
	_ = pr.Close()
	tarErr := <-errCh
	stopCancel()
	syncErr := f.Sync()
	closeErr := f.Close()

	if cerr := ctx.Err(); cerr != nil {
		return fmt.Errorf("build ext4 tools image: %w", cerr)
	}
	if tarErr != nil && !errors.Is(tarErr, io.ErrClosedPipe) {
		return fmt.Errorf("stream tools tar: %w", tarErr)
	}
	if convErr != nil {
		return fmt.Errorf("convert tools image to ext4: %w. Try: install erofs-utils or retry wall install microvm", convErr)
	}
	if tarErr != nil {
		return fmt.Errorf("stream tools tar: %w", tarErr)
	}
	if syncErr != nil {
		return fmt.Errorf("sync ext4 tools image: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close ext4 tools image: %w", closeErr)
	}
	return nil
}

func buildToolsEROFS(ctx context.Context, mkfsBin, helperBin, vtBin, vtName string, epoch int64, outPath string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("build EROFS tools image: %w", err)
	}
	pr, pw := io.Pipe()
	stopCancel := context.AfterFunc(ctx, func() {
		cerr := ctx.Err()
		_ = pr.CloseWithError(cerr)
		_ = pw.CloseWithError(cerr)
	})
	errCh := make(chan error, 1)
	go func() {
		errCh <- writeToolsTar(ctx, pw, helperBin, vtBin, vtName, epoch)
	}()

	cmd := exec.CommandContext(ctx, mkfsBin,
		"--tar=f",
		"--all-root",
		"-U", "clear",
		"-T", strconv.FormatInt(epoch, 10),
		"--mkfs-time",
		"-b", "4096",
		"--quiet",
		outPath,
	)
	cmd.Stdin = pr
	stderr := NewTailBuffer(MaxVMMStderrBytes)
	cmd.Stderr = stderr
	configureManagedCmd(cmd)
	runErr := cmd.Run()
	_ = pr.Close()
	tarErr := <-errCh
	stopCancel()
	if cerr := ctx.Err(); cerr != nil {
		return fmt.Errorf("build EROFS tools image: %w", cerr)
	}
	if tarErr != nil && !errors.Is(tarErr, io.ErrClosedPipe) {
		return fmt.Errorf("stream tools tar: %w", tarErr)
	}
	if runErr != nil {
		return fmt.Errorf("mkfs.erofs failed (%s): %w. Try: ensure erofs-utils 1.8+ is installed", strings.TrimSpace(stderr.String()), runErr)
	}
	if tarErr != nil {
		return fmt.Errorf("stream tools tar: %w", tarErr)
	}
	return nil
}

func writeToolsTar(ctx context.Context, w *io.PipeWriter, helperBin, vtBin, vtName string, epochSec int64) error {
	tw := tar.NewWriter(w)
	epoch := time.Unix(epochSec, 0).UTC()
	// Empty mountpoint directories in the tools image (isolation spec 20.1).
	mountDirs := []string{
		"bin",
		"dev",
		"mnt",
		"mnt/agents",
		"mnt/image",
		"mnt/root",
		"mnt/session",
		"proc",
		"run",
		"sys",
		"tmp",
	}

	for _, d := range mountDirs {
		if err := ctx.Err(); err != nil {
			_ = w.CloseWithError(err)
			return err
		}
		if err := tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeDir,
			Name:     d,
			Mode:     0o755,
			ModTime:  epoch,
			Format:   tar.FormatPAX,
		}); err != nil {
			_ = w.CloseWithError(err)
			return fmt.Errorf("write dir %s: %w", d, err)
		}
	}
	if err := addFileToTar(ctx, tw, "init", helperBin, 0o755, epoch); err != nil {
		_ = w.CloseWithError(err)
		return err
	}
	if vtBin != "" && vtName != "" {
		if err := addFileToTar(ctx, tw, "bin/"+vtName, vtBin, 0o755, epoch); err != nil {
			_ = w.CloseWithError(err)
			return err
		}
	}
	if err := tw.Close(); err != nil {
		_ = w.CloseWithError(err)
		return fmt.Errorf("close tools tar: %w", err)
	}
	_ = w.Close()
	return nil
}

func addFileToTar(ctx context.Context, tw *tar.Writer, tarName, hostPath string, mode int64, modTime time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	absPath, err := filepath.Abs(filepath.Clean(hostPath))
	if err != nil {
		return fmt.Errorf("resolve %s: %w", hostPath, err)
	}
	if resolved, rerr := filepath.EvalSymlinks(absPath); rerr == nil {
		absPath = resolved
	}
	f, err := supply.OpenReadOnlyNoFollow(absPath)
	if err != nil {
		return fmt.Errorf("open %s: %w", hostPath, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat %s: %w", hostPath, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", hostPath)
	}
	if fi.Size() > maxToolsExt4Bytes {
		return fmt.Errorf("%s size %d exceeds %d MiB tools image cap", hostPath, fi.Size(), maxToolsExt4Bytes>>20)
	}
	if err := tw.WriteHeader(&tar.Header{
		Typeflag: tar.TypeReg,
		Name:     tarName,
		Size:     fi.Size(),
		Mode:     mode,
		ModTime:  modTime,
		Format:   tar.FormatPAX,
	}); err != nil {
		return fmt.Errorf("write tar header %s: %w", tarName, err)
	}
	if _, err := io.CopyN(tw, f, fi.Size()); err != nil {
		return fmt.Errorf("copy %s into tar: %w", hostPath, err)
	}
	return nil
}

func withToolsTryHint(err error, dir string) error {
	if err == nil || strings.Contains(err.Error(), "Try:") {
		return err
	}
	return fmt.Errorf("%w. Try: check free disk space and permissions under %s, or reinstall the host helper", err, dir)
}
