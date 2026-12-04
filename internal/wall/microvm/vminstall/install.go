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
	absDir, label, err := validateRuntimeInstallDir(dir)
	if err != nil {
		return nil, err
	}
	parent := filepath.Dir(absDir)

	var unlockStore func()
	artDir, err := filepath.Abs(filepath.Clean(paths.ArtefactsDir()))
	if err != nil {
		return nil, fmt.Errorf("resolve artefacts directory: %w", err)
	}
	if filepath.VolumeName(artDir) == filepath.VolumeName(absDir) {
		rel, rerr := filepath.Rel(artDir, absDir)
		if rerr != nil {
			return nil, fmt.Errorf("resolve runtime install path %s against %s: %w", absDir, artDir, rerr)
		}
		if rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			u, lerr := wall.LockFile(ctx, filepath.Join(artDir, ".store.lock"), false)
			if lerr != nil {
				return nil, fmt.Errorf("lock runtime store: %w", lerr)
			}
			unlockStore = u
		}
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

func validateRuntimeInstallDir(dir string) (absDir, label string, err error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return "", "", microvm.HintError("runtime install directory is empty", "Pass a target directory for the runtime bundle.")
	}
	clean := filepath.Clean(trimmed)
	if clean == "." || clean == ".." || clean == string(filepath.Separator) {
		return "", "", microvm.HintError(fmt.Sprintf("invalid runtime install directory %q", dir), "Pass a named runtime bundle directory.")
	}
	absDir, err = filepath.Abs(clean)
	if err != nil {
		return "", "", fmt.Errorf("resolve runtime install directory %q: %w", dir, err)
	}
	label = filepath.Base(absDir)
	if label == "" || label == "." || label == ".." || label == string(filepath.Separator) {
		return "", "", microvm.HintError(fmt.Sprintf("invalid runtime install directory %q", dir), "Pass a named runtime bundle directory.")
	}
	return absDir, label, nil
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
	dir := strings.TrimSpace(opts.Dir)
	toolsDir := opts.ToolsDir
	if dir == "" {
		dir = strings.TrimSpace(opts.DefaultDir)
		if toolsDir == "" {
			toolsDir = paths.ToolsImagesDir()
		}
	} else if toolsDir == "" {
		toolsDir = filepath.Join(filepath.Clean(dir), "tools")
	}
	absDir, label, err := validateRuntimeInstallDir(dir)
	if err != nil {
		return RuntimeInstallOutcome{}, err
	}
	arch := opts.Arch
	if arch == "" {
		arch = runtime.GOARCH
	}

	unlock, err := LockRuntimeInstall(ctx, absDir)
	if err != nil {
		return RuntimeInstallOutcome{}, err
	}
	defer unlock()

	if err := ensureFiles(ctx, absDir, arch); err != nil {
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

	receiptPath := filepath.Join(filepath.Dir(absDir), label+".json")
	if err := wall.WriteJSONAtomic(receiptPath, buildReceipt(label, arch, toolsRec), 0o600); err != nil {
		return RuntimeInstallOutcome{}, fmt.Errorf("write %s runtime receipt: %w", receiptKind, err)
	}

	return RuntimeInstallOutcome{
		Dir:      absDir,
		ToolsDir: toolsDir,
		Arch:     arch,
		Tools:    toolsRec,
	}, nil
}
