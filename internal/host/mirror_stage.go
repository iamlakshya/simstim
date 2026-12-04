package host

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
)

const maxStageCopyDepth = 64

var (
	maxStageCopyEntries       = 50_000
	maxStageCopyBytes   int64 = 2 << 30 // 2 GiB safety ceiling across staged tree copies
)

func openValidatedStageDir(stageDir, stageRel, errCode, what string) (*os.Root, string, error) {
	rel, err := cleanStageRel(stageRel)
	if err != nil {
		return nil, "", err
	}
	stageRoot, err := os.OpenRoot(stageDir)
	if err != nil {
		return nil, "", UserError(errCode, "staged "+what+" files are missing", "Run the command again.")
	}
	st, err := stageRoot.Lstat(rel)
	if err != nil || !st.IsDir() || st.Mode()&fs.ModeSymlink != 0 {
		_ = stageRoot.Close()
		return nil, "", UserError(errCode, "staged "+what+" folder is missing", "Run the command again.")
	}
	return stageRoot, rel, nil
}

func applyMirrorWorkspaceCopy(m *Manifest, stageDir string, ws *api.WorkspaceCopySpec) error {
	if ws == nil {
		return nil
	}
	stageRoot, rel, err := openValidatedStageDir(stageDir, ws.StageRel, "upload", "workspace")
	if err != nil {
		return err
	}
	defer stageRoot.Close()

	dst := paths.WorkDir(m.ID)
	if m.Wall != nil && m.Wall.WorkspaceHost != "" {
		dst = m.Wall.WorkspaceHost
	}
	if err := paths.EnsurePrivateDir(dst); err != nil {
		return err
	}
	dstRoot, err := os.OpenRoot(dst)
	if err != nil {
		return fmt.Errorf("open workspace %s: %w", dst, err)
	}
	defer dstRoot.Close()
	if err := copyStageTreeToRoot(stageRoot, rel, dstRoot, "", false); err != nil {
		return err
	}
	return ensureGuestCwdSubdir(dst, m)
}

func copyStagedUntrackedToRepo(stageRoot *os.Root, stageRel, destDir string) error {
	clean, err := cleanStageRel(stageRel)
	if err != nil {
		return err
	}
	st, err := stageRoot.Lstat(clean)
	if err != nil || !st.IsDir() || st.Mode()&fs.ModeSymlink != 0 {
		return UserError("seed_failed", "staged untracked files folder is missing", "Run the command again.")
	}
	dstRoot, err := os.OpenRoot(destDir)
	if err != nil {
		return fmt.Errorf("open seeded repository %s: %w", destDir, err)
	}
	defer dstRoot.Close()
	return copyStageTreeToRoot(stageRoot, clean, dstRoot, "", true)
}

type stageCopyBudget struct {
	entries int
	bytes   int64
}

// copyStageTreeToRoot copies regular files and directories from srcRoot/srcRel
// into dstRoot/dstRel without following symlinks, enforcing entry, byte and
// depth limits. When refuseGit is true, any ".git" path segment is refused so
// untracked files can never touch git metadata.
func copyStageTreeToRoot(srcRoot *os.Root, srcRel string, dstRoot *os.Root, dstRel string, refuseGit bool) error {
	var budget stageCopyBudget
	return copyStageTreeWalk(srcRoot, srcRel, dstRoot, dstRel, refuseGit, 0, &budget)
}

func copyStageTreeWalk(srcRoot *os.Root, srcRel string, dstRoot *os.Root, dstRel string, refuseGit bool, depth int, budget *stageCopyBudget) error {
	if depth > maxStageCopyDepth {
		return UserError("cp_too_big", fmt.Sprintf("staged folder exceeds maximum nesting depth (%d)", maxStageCopyDepth), "Reduce folder nesting and try again.")
	}
	err := readDirBatchInRoot(srcRoot, srcRel, func(e fs.DirEntry) error {
		name := e.Name()
		if refuseGit && strings.EqualFold(name, ".git") {
			return UserError("seed_failed", "refused staged untracked file inside .git", "Remove .git from untracked files and try again.")
		}
		budget.entries++
		if budget.entries > maxStageCopyEntries {
			return UserError("cp_too_big", fmt.Sprintf("staged folder exceeds maximum entry count (%d)", maxStageCopyEntries), "Reduce staged file count and try again.")
		}
		childSrc := srcRel + "/" + name
		childDst := name
		if dstRel != "" {
			childDst = dstRel + "/" + name
		}
		fi, err := srcRoot.Lstat(childSrc)
		if err != nil {
			return fmt.Errorf("stat staged %s: %w", childSrc, err)
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return nil
		}
		if fi.IsDir() {
			if err := dstRoot.MkdirAll(childDst, 0o700); err != nil {
				return fmt.Errorf("create folder %s: %w", childDst, err)
			}
			return copyStageTreeWalk(srcRoot, childSrc, dstRoot, childDst, refuseGit, depth+1, budget)
		}
		if !fi.Mode().IsRegular() {
			return nil
		}
		rem := maxStageCopyBytes - budget.bytes
		if rem < 0 || fi.Size() > rem {
			return UserError("cp_too_big", fmt.Sprintf("staged files exceed the %d-byte limit", maxStageCopyBytes), "Reduce staged file size and try again.")
		}
		n, err := copyFileBetweenRootsBounded(srcRoot, childSrc, dstRoot, childDst, fi.Mode().Perm(), rem)
		if errors.Is(err, errCopyTooBig) {
			return UserError("cp_too_big", fmt.Sprintf("staged files exceed the %d-byte limit", maxStageCopyBytes), "Reduce staged file size and try again.")
		}
		if err != nil {
			return err
		}
		budget.bytes += n
		return nil
	})
	if err != nil {
		return err
	}
	return nil
}

func ensureGuestCwdSubdir(workHostDir string, m *Manifest) error {
	if m == nil || m.Wall == nil || m.Wall.WorkspaceGuest == "" || m.Cwd == "" {
		return nil
	}
	rel, ok := trimGuestPrefix(path.Clean(m.Cwd), path.Clean(m.Wall.WorkspaceGuest))
	if !ok || rel == "" {
		return nil
	}
	root, err := os.OpenRoot(workHostDir)
	if err != nil {
		return fmt.Errorf("open workspace %s: %w", workHostDir, err)
	}
	defer root.Close()
	if err := root.MkdirAll(rel, 0o700); err != nil {
		return fmt.Errorf("create working directory %s: %w", rel, err)
	}
	return nil
}
