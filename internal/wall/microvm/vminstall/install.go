package vminstall

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

// RuntimeInstallOptions holds the driver-independent inputs for installing a
// pinned microvm runtime bundle, optional tools image and receipt JSON.
type RuntimeInstallOptions struct {
	Dir        string
	DefaultDir string
	ToolsDir   string
	Arch       string
	HelperBin  string
	ShadowVT   string
	VTName     string
	MkfsErofs  string
}

// RuntimeInstallOutcome returns the resolved directories, architecture and
// optional built tools record from InstallRuntimeBundle.
type RuntimeInstallOutcome struct {
	Dir      string
	ToolsDir string
	Arch     string
	Tools    *microvm.ToolsRecord
}

// LockRuntimeInstall acquires the runtime install locks for dir in canonical
// order: when dir resides under paths.ArtefactsDir(), it first takes a shared
// lock on artefacts/.store.lock (coordinating with host runtime pruning), then
// takes an exclusive lock on <parent>/.<label>.lock.
func LockRuntimeInstall(ctx context.Context, dir string) (func(), error) {
	cleanDir := filepath.Clean(dir)
	label := filepath.Base(cleanDir)
	parent := filepath.Dir(cleanDir)

	var unlockStore func()
	artDir := filepath.Clean(paths.ArtefactsDir())
	if rel, err := filepath.Rel(artDir, cleanDir); err == nil &&
		rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		u, err := wall.LockFile(ctx, filepath.Join(artDir, ".store.lock"), false)
		if err != nil {
			return nil, fmt.Errorf("lock runtime store: %w", err)
		}
		unlockStore = u
	}

	unlockLabel, err := wall.LockFile(ctx, filepath.Join(parent, "."+label+".lock"), true)
	if err != nil {
		if unlockStore != nil {
			unlockStore()
		}
		return nil, fmt.Errorf("lock runtime label %s: %w", label, err)
	}
	return func() {
		unlockLabel()
		if unlockStore != nil {
			unlockStore()
		}
	}, nil
}

// InstallRuntimeBundle resolves directory and architecture defaults, acquires
// runtime install locks around downloading/verifying driver files, optionally
// building the helper-keyed tools image, and atomically writing the sibling
// <label>.json receipt.
func InstallRuntimeBundle(
	ctx context.Context,
	opts RuntimeInstallOptions,
	ensureFiles func(ctx context.Context, dir, arch string) error,
	buildReceipt func(label, arch string, tools *microvm.ToolsRecord) any,
	receiptKind string,
) (RuntimeInstallOutcome, error) {
	dir := opts.Dir
	toolsDir := opts.ToolsDir
	if dir == "" {
		dir = opts.DefaultDir
		if toolsDir == "" {
			toolsDir = paths.ToolsImagesDir()
		}
	} else if toolsDir == "" {
		toolsDir = filepath.Join(filepath.Clean(dir), "tools")
	}
	arch := opts.Arch
	if arch == "" {
		arch = runtime.GOARCH
	}

	unlock, err := LockRuntimeInstall(ctx, dir)
	if err != nil {
		return RuntimeInstallOutcome{}, err
	}
	defer unlock()

	if err := ensureFiles(ctx, dir, arch); err != nil {
		return RuntimeInstallOutcome{}, err
	}

	var toolsRec *microvm.ToolsRecord
	if opts.HelperBin != "" {
		rec, err := EnsureToolsImageForHelper(ctx, opts.HelperBin, ToolsBuildOptions{
			Dir:               toolsDir,
			MkfsErofs:         opts.MkfsErofs,
			AllowExt4Fallback: true,
			ShadowVT:          opts.ShadowVT,
			VTName:            opts.VTName,
		})
		if err != nil {
			return RuntimeInstallOutcome{}, err
		}
		toolsRec = &rec
	}

	cleanDir := filepath.Clean(dir)
	label := filepath.Base(cleanDir)
	receiptPath := filepath.Join(filepath.Dir(cleanDir), label+".json")
	if err := wall.WriteJSONAtomic(receiptPath, buildReceipt(label, arch, toolsRec), 0o600); err != nil {
		return RuntimeInstallOutcome{}, fmt.Errorf("write %s runtime receipt: %w", receiptKind, err)
	}

	return RuntimeInstallOutcome{
		Dir:      dir,
		ToolsDir: toolsDir,
		Arch:     arch,
		Tools:    toolsRec,
	}, nil
}
