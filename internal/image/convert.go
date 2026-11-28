package image

import (
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/Microsoft/hcsshim/ext4/dmverity"
	"github.com/Microsoft/hcsshim/ext4/tar2ext4"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

const verityBlockSize = 4096

// ConvertOptions configures OCI-to-ext4 conversion.
type ConvertOptions struct {
	Limits           Limits
	ExpectedRootHash string
	Logger           *slog.Logger
}

// ConvertResult describes a converted read-only ext4 + dm-verity disk image.
type ConvertResult struct {
	RootHash   string
	DataBlocks uint64
	Size       int64
	Stats      FlattenStats
}

// ConvertImage flattens img, converts it to a read-only ext4 file with an
// appended dm-verity superblock and Merkle tree via hcsshim tar2ext4, verifies
// the root hash if opts.ExpectedRootHash is set, and atomically writes outPath
// with mode 0444.
func ConvertImage(img v1.Image, ref, outPath string, opts ConvertOptions) (res ConvertResult, err error) {
	res, _, err = ConvertAndExtractImage(img, ref, outPath, "", opts)
	return res, err
}

type flattenExtractResult struct {
	stats   FlattenStats
	rf      RootfsRecord
	flatErr error
	convErr error
	fsErr   error
}

func runFlattenAndConvert(img v1.Image, ref string, tmp *os.File, rfStage string, opts ConvertOptions) flattenExtractResult {
	prExt4, pwExt4 := io.Pipe()
	var (
		prFS   *io.PipeReader
		pwFS   *io.PipeWriter
		fsDone chan struct {
			rec RootfsRecord
			err error
		}
		flatWriter io.Writer = pwExt4
	)
	if rfStage != "" {
		prFS, pwFS = io.Pipe()
		flatWriter = io.MultiWriter(pwExt4, pwFS)
		fsDone = make(chan struct {
			rec RootfsRecord
			err error
		}, 1)
		go func() {
			rec, rerr := ExtractRootfs(prFS, ref, rfStage, opts.Limits)
			_ = prFS.Close()
			fsDone <- struct {
				rec RootfsRecord
				err error
			}{rec: rec, err: rerr}
		}()
	}

	done := make(chan struct {
		stats FlattenStats
		err   error
	}, 1)
	go func() {
		stats, ferr := Flatten(img, ref, opts.Limits, flatWriter)
		_ = pwExt4.CloseWithError(ferr)
		if pwFS != nil {
			_ = pwFS.CloseWithError(ferr)
		}
		done <- struct {
			stats FlattenStats
			err   error
		}{stats: stats, err: ferr}
	}()

	convErr := tar2ext4.Convert(prExt4, tmp, tar2ext4.AppendDMVerity)
	if convErr == nil {
		_, _ = io.Copy(io.Discard, prExt4)
	}
	_ = prExt4.Close()

	flat := <-done
	out := flattenExtractResult{stats: flat.stats, flatErr: flat.err, convErr: convErr}
	if fsDone != nil {
		fsRes := <-fsDone
		out.rf, out.fsErr = fsRes.rec, fsRes.err
	}
	return out
}

// ConvertAndExtractImage flattens img once and writes both the read-only
// ext4+dm-verity disk at outPath and (when rootfsOutDir is non-empty) the
// sealed read-only unpacked rootfs at rootfsOutDir. Both are staged and only
// installed after ExpectedRootHash passes.
func ConvertAndExtractImage(img v1.Image, ref, outPath, rootfsOutDir string, opts ConvertOptions) (res ConvertResult, rf RootfsRecord, err error) {
	dir := filepath.Dir(outPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return res, rf, fmt.Errorf("create image directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".rootfs-*.tmp")
	if err != nil {
		return res, rf, fmt.Errorf("create temporary image file: %w", err)
	}
	tmpPath := tmp.Name()
	var rfStage string
	if rootfsOutDir != "" {
		rfStage = filepath.Join(filepath.Dir(rootfsOutDir), ".rootfs-install-"+filepath.Base(tmpPath))
	}
	cleanup := true
	defer func() {
		_ = tmp.Close()
		if cleanup {
			_ = os.Remove(tmpPath)
			if rfStage != "" {
				_ = RemoveTree(rfStage)
			}
		}
	}()

	run := runFlattenAndConvert(img, ref, tmp, rfStage, opts)
	res.Stats = run.stats
	rf = run.rf
	if run.flatErr != nil {
		return res, rf, run.flatErr
	}
	if run.convErr != nil {
		return res, rf, badLayer(ref, fmt.Sprintf("convert to ext4: %v", run.convErr), run.convErr)
	}
	if run.fsErr != nil {
		return res, rf, run.fsErr
	}

	if res.Stats.DroppedDevices > 0 && opts.Logger != nil {
		opts.Logger.Info("dropped device nodes from image", "ref", ref, "count", res.Stats.DroppedDevices)
	}

	rootHash, dataBlocks, size, err := InspectExt4Verity(tmp)
	if err != nil {
		return res, rf, fmt.Errorf("inspect ext4 image: %w", err)
	}
	if opts.ExpectedRootHash != "" && !strings.EqualFold(rootHash, opts.ExpectedRootHash) {
		return res, rf, rootMismatch(ref, rootHash, opts.ExpectedRootHash)
	}

	if err := tmp.Sync(); err != nil {
		return res, rf, fmt.Errorf("sync image file: %w", err)
	}
	if err := tmp.Chmod(0o444); err != nil {
		return res, rf, fmt.Errorf("set image mode: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return res, rf, fmt.Errorf("close image file: %w", err)
	}
	if rootfsOutDir != "" {
		if err := installRootfsDir(rfStage, rootfsOutDir); err != nil {
			return res, rf, err
		}
		rfStage = ""
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		if rootfsOutDir != "" {
			_ = RemoveTree(rootfsOutDir)
		}
		return res, rf, fmt.Errorf("install image file: %w", err)
	}
	cleanup = false

	res.RootHash = rootHash
	res.DataBlocks = dataBlocks
	res.Size = size
	rf.RootHash = rootHash
	return res, rf, nil
}

// ConvertTar converts a pre-flattened tar stream to an ext4 + dm-verity file in
// w and returns its root hash and data block count.
func ConvertTar(r io.Reader, w io.ReadWriteSeeker) (rootHash string, dataBlocks uint64, err error) {
	if err := tar2ext4.Convert(r, w, tar2ext4.AppendDMVerity); err != nil {
		return "", 0, fmt.Errorf("convert tar to ext4: %w", err)
	}
	rh, db, _, err := InspectExt4Verity(w)
	if err != nil {
		return "", 0, err
	}
	return rh, db, nil
}

// InspectExt4Verity reads the ext4 superblock and the appended dm-verity
// superblock and first Merkle tree block, returning the lowercase hex root hash
// (computed via dmverity.RootHash), the number of 4 KiB ext4 data blocks, and
// the total file size in bytes.
func InspectExt4Verity(rs io.ReadSeeker) (rootHash string, dataBlocks uint64, totalSize int64, err error) {
	totalSize, err = rs.Seek(0, io.SeekEnd)
	if err != nil {
		return "", 0, 0, fmt.Errorf("measure image size: %w", err)
	}
	if _, err := rs.Seek(0, io.SeekStart); err != nil {
		return "", 0, 0, fmt.Errorf("seek image start: %w", err)
	}

	fsSize, blkSize, err := tar2ext4.Ext4FileSystemSize(rs)
	if err != nil {
		return "", 0, 0, fmt.Errorf("read ext4 superblock: %w", err)
	}
	if blkSize != verityBlockSize || fsSize <= 0 || fsSize%verityBlockSize != 0 {
		return "", 0, 0, fmt.Errorf("unexpected ext4 geometry: size=%d block_size=%d", fsSize, blkSize)
	}
	dataBlocks = uint64(fsSize / verityBlockSize)

	if _, err := rs.Seek(fsSize, io.SeekStart); err != nil {
		return "", 0, 0, fmt.Errorf("seek dm-verity superblock: %w", err)
	}
	vi, err := dmverity.ReadDMVerityInfoReader(rs)
	if err != nil {
		return "", 0, 0, fmt.Errorf("read dm-verity superblock: %w", err)
	}
	if vi.DataBlocks != dataBlocks {
		return "", 0, 0, fmt.Errorf("dm-verity data blocks %d differ from ext4 %d", vi.DataBlocks, dataBlocks)
	}

	// Also compute the root hash directly from the first block of the Merkle
	// tree via dmverity.RootHash (spec 20.2 step 5).
	if _, err := rs.Seek(fsSize+verityBlockSize, io.SeekStart); err != nil {
		return "", 0, 0, fmt.Errorf("seek dm-verity tree: %w", err)
	}
	firstTreeBlock := make([]byte, verityBlockSize)
	if _, err := io.ReadFull(rs, firstTreeBlock); err != nil {
		return "", 0, 0, fmt.Errorf("read dm-verity root block: %w", err)
	}
	computed := hex.EncodeToString(dmverity.RootHash(firstTreeBlock))
	if computed != vi.RootDigest {
		return "", 0, 0, fmt.Errorf("dm-verity root hash mismatch: computed %s, header %s", computed, vi.RootDigest)
	}
	return computed, dataBlocks, totalSize, nil
}

// installRootfsDir replaces dest with the unpacked rootfs at stage, then
// seals dest's own folder read-only (its contents are sealed already).
func installRootfsDir(stage, dest string) error {
	if _, err := os.Lstat(dest); err == nil {
		if err := RemoveTree(dest); err != nil {
			return fmt.Errorf("replace rootfs directory: %w", err)
		}
	}
	if err := os.Rename(stage, dest); err != nil {
		return fmt.Errorf("install rootfs directory: %w", err)
	}
	return sealRootfsTop(dest)
}
