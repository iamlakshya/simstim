package vminstall

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Microsoft/hcsshim/ext4/tar2ext4"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
	"github.com/iamlakshya/simstim/internal/wall/procrun"
)

func buildToolsExt4(ctx context.Context, helperBin, vtBin, vtName string, epoch int64, outPath string) error {
	helperSnap, err := snapshotToolsInput(ctx, helperBin)
	if err != nil {
		return err
	}
	defer helperSnap.close()
	var vtSnap *toolsInputSnapshot
	if vtBin != "" && vtName != "" {
		if err := validateVTName(vtName); err != nil {
			return err
		}
		vtSnap, err = snapshotToolsInput(ctx, vtBin)
		if err != nil {
			return err
		}
		defer vtSnap.close()
	}
	return buildToolsExt4FromSnapshots(ctx, helperSnap, vtSnap, vtName, epoch, outPath)
}

func buildToolsExt4FromSnapshots(ctx context.Context, helperSnap, vtSnap *toolsInputSnapshot, vtName string, epoch int64, outPath string) error {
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
		errCh <- writeToolsTar(ctx, pw, helperSnap, vtSnap, vtName, epoch)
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
		return microvm.HintWrap("convert tools image to ext4", convErr, fmt.Sprintf("Install erofs-utils or retry %s wall install microvm.", brand.Name))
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
	helperSnap, err := snapshotToolsInput(ctx, helperBin)
	if err != nil {
		return err
	}
	defer helperSnap.close()
	var vtSnap *toolsInputSnapshot
	if vtBin != "" && vtName != "" {
		if err := validateVTName(vtName); err != nil {
			return err
		}
		vtSnap, err = snapshotToolsInput(ctx, vtBin)
		if err != nil {
			return err
		}
		defer vtSnap.close()
	}
	return buildToolsEROFSFromSnapshots(ctx, mkfsBin, helperSnap, vtSnap, vtName, epoch, outPath)
}

func buildToolsEROFSFromSnapshots(ctx context.Context, mkfsBin string, helperSnap, vtSnap *toolsInputSnapshot, vtName string, epoch int64, outPath string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("build EROFS tools image: %w", err)
	}
	runCtx := ctx
	var cancelFallback context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		runCtx, cancelFallback = context.WithTimeout(ctx, toolsBuildFallbackTimeout)
		defer cancelFallback()
	}
	pr, pw := io.Pipe()
	stopCancel := context.AfterFunc(runCtx, func() {
		cerr := runCtx.Err()
		_ = pr.CloseWithError(cerr)
		_ = pw.CloseWithError(cerr)
	})
	errCh := make(chan error, 1)
	go func() {
		errCh <- writeToolsTar(runCtx, pw, helperSnap, vtSnap, vtName, epoch)
	}()

	stderr := microvm.NewTailBuffer(microvm.MaxVMMStderrBytes)
	runErr := procrun.RunCmdStdio(runCtx, pr, nil, stderr, mkfsBin,
		"--tar=f",
		"--all-root",
		"-U", "clear",
		"-T", strconv.FormatInt(epoch, 10),
		"--mkfs-time",
		"-b", "4096",
		"--quiet",
		outPath,
	)
	_ = pr.Close()
	tarErr := <-errCh
	stopCancel()
	if cerr := runCtx.Err(); cerr != nil {
		return fmt.Errorf("build EROFS tools image: %w", cerr)
	}
	if tarErr != nil && !errors.Is(tarErr, io.ErrClosedPipe) {
		return fmt.Errorf("stream tools tar: %w", tarErr)
	}
	if runErr != nil {
		return microvm.HintWrap(
			fmt.Sprintf("mkfs.erofs failed (%s)", strings.TrimSpace(stderr.String())),
			runErr,
			"Ensure erofs-utils 1.8+ is installed.",
		)
	}
	if tarErr != nil {
		return fmt.Errorf("stream tools tar: %w", tarErr)
	}
	return nil
}

func writeToolsTar(ctx context.Context, w *io.PipeWriter, helperSnap, vtSnap *toolsInputSnapshot, vtName string, epochSec int64) error {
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
	if err := writeSnapshotToTar(ctx, tw, "init", helperSnap, 0o755, epoch); err != nil {
		_ = w.CloseWithError(err)
		return err
	}
	if vtSnap != nil && vtName != "" {
		if err := validateVTName(vtName); err != nil {
			_ = w.CloseWithError(err)
			return err
		}
		if err := writeSnapshotToTar(ctx, tw, "bin/"+vtName, vtSnap, 0o755, epoch); err != nil {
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
