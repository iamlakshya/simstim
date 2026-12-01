package host

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

const (
	maxMirrorWalkDepth  = 32
	maxStageCopyDepth   = 64
	maxStageCopyEntries = 50_000
	maxStageCopyBytes   = 2 << 30 // 2 GiB safety ceiling across staged tree copies
)

func mirrorHomeDir(id string) string {
	return filepath.Join(paths.SessionDir(id), "mirror-home")
}

func storedGuestHome(raw, resolved string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	return resolved
}

func mirrorPathError(err error) error {
	msg, hint := err.Error(), "Use a clean absolute project and home path."
	if before, after, ok := strings.Cut(msg, ". Try: "); ok {
		msg, hint = before, after
	}
	return UserError("bad_path", msg, hint)
}

func resolveMirrorGuestHome(raw string) (string, error) {
	clean, err := api.CheckGuestHomePath(raw)
	if err != nil {
		return "", mirrorPathError(err)
	}
	return clean, nil
}

func resolveMirrorWorkspaceGuest(raw, guestHome string) (string, error) {
	clean, err := api.CheckGuestWorkspacePath(raw, guestHome)
	if err != nil {
		return "", mirrorPathError(err)
	}
	return clean, nil
}

func resolveMirrorGuestCwd(raw, wsGuest string) (string, error) {
	clean, err := api.CheckGuestCwd(raw, wsGuest)
	if err != nil {
		return "", mirrorPathError(err)
	}
	return clean, nil
}

// isMirroredWorkspace reports whether m uses a laptop-mirrored workspace path
// (rather than the default /work/scratch or /work path) so StartDeferred keeps
// WorkspaceGuest and GuestCwd intact instead of rewriting them to /work/<name>.
func isMirroredWorkspace(m *Manifest) bool {
	if m == nil || m.Wall == nil {
		return false
	}
	if m.Wall.GuestHome != "" {
		return true
	}
	ws := m.Wall.WorkspaceGuest
	return ws != "" && ws != "/work" && ws != "/work/scratch"
}

func cleanMirrorDirs(dirs []string) ([]string, error) {
	if len(dirs) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(dirs))
	for _, raw := range dirs {
		clean, err := api.CheckMirrorHomeRelPath(raw)
		if err != nil {
			return nil, mirrorPathError(err)
		}
		if !slices.Contains(out, clean) {
			out = append(out, clean)
		}
	}
	sort.Strings(out)
	return out, nil
}

// saveMirrorHomeFiles replaces a session's stored non-secret mirrored laptop
// agent settings under ~/.local/state/<name>/sessions/<id>/mirror-home.
// Files are sanitised and written into a sibling staging folder first, then
// swapped into place so rejected TOML or write failures never destroy existing
// settings.
func saveMirrorHomeFiles(id string, files []api.HomeFile, cleanDirs []string) ([]string, error) {
	if err := api.ValidateMirrorHomeFiles(files, cleanDirs); err != nil {
		return nil, mirrorPathError(err)
	}
	cleanedDirs, err := cleanMirrorDirs(cleanDirs)
	if err != nil {
		return nil, err
	}
	dst := mirrorHomeDir(id)
	if len(files) == 0 {
		if err := os.RemoveAll(dst); err != nil {
			return nil, fmt.Errorf("clear mirrored settings: %w", err)
		}
		return cleanedDirs, nil
	}
	sessDir := paths.SessionDir(id)
	if err := paths.EnsurePrivateDir(sessDir); err != nil {
		return nil, err
	}
	tmpDir, err := os.MkdirTemp(sessDir, ".mirror-home-tmp-*")
	if err != nil {
		return nil, fmt.Errorf("create mirrored settings staging folder: %w", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.RemoveAll(tmpDir)
		}
	}()
	if err := writeMirrorHomeStage(tmpDir, files); err != nil {
		return nil, err
	}
	if err := swapDirAtomic(tmpDir, dst, sessDir, ".mirror-home-old-"); err != nil {
		return nil, fmt.Errorf("install mirrored settings: %w", err)
	}
	cleanupTmp = false
	return cleanedDirs, nil
}

func writeMirrorHomeStage(tmpDir string, files []api.HomeFile) error {
	root, err := os.OpenRoot(tmpDir)
	if err != nil {
		return fmt.Errorf("open mirrored settings folder: %w", err)
	}
	defer root.Close()
	for _, f := range files {
		clean, err := api.CheckMirrorHomeRelPath(f.RelPath)
		if err != nil {
			return mirrorPathError(err)
		}
		data, err := sandbox.SanitizeMirrorHomeFileData(clean, f.Data)
		if err != nil {
			return mirrorPathError(err)
		}
		if dir := path.Dir(clean); dir != "." && dir != "" {
			if err := root.MkdirAll(dir, 0o700); err != nil {
				return fmt.Errorf("create mirrored settings folder %s: %w", dir, err)
			}
		}
		mode := fs.FileMode(0o600)
		if f.Mode&0o111 != 0 {
			mode = 0o700
		}
		if err := root.WriteFile(clean, data, mode); err != nil {
			return fmt.Errorf("write mirrored setting %s: %w", clean, err)
		}
	}
	return nil
}

// swapDirAtomic replaces dst with src by rotating any existing dst into a
// sibling backup inside parent, renaming src -> dst, restoring the backup on
// failure, and removing the backup on success.
func swapDirAtomic(src, dst, parent, backupPrefix string) error {
	var backup string
	if _, err := os.Lstat(dst); err == nil {
		backup = filepath.Join(parent, fmt.Sprintf("%s%d", backupPrefix, time.Now().UnixNano()))
		if err := os.Rename(dst, backup); err != nil {
			return fmt.Errorf("rotate existing %s: %w", dst, err)
		}
	}
	if err := os.Rename(src, dst); err != nil {
		if backup != "" {
			_ = os.Rename(backup, dst)
		}
		return fmt.Errorf("rename %s into %s: %w", src, dst, err)
	}
	if backup != "" {
		_ = removeReadOnlyTree(backup)
	}
	return nil
}

// LoadMirrorHomeFiles reads a session's stored non-secret laptop agent settings
// so the supervisor can send them in StartReq on every sandbox start.
func LoadMirrorHomeFiles(id string) ([]api.HomeFile, error) {
	dir := mirrorHomeDir(id)
	st, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("stat mirrored settings: %w", err)
	}
	if !st.IsDir() || st.Mode()&fs.ModeSymlink != 0 {
		return nil, nil
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open mirrored settings: %w", err)
	}
	defer root.Close()

	var files []api.HomeFile
	var total int64
	if err := readMirrorHomeWalk(root, "", 0, &files, &total); err != nil {
		return nil, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].RelPath < files[j].RelPath })
	return files, nil
}

func readMirrorHomeWalk(root *os.Root, rel string, depth int, out *[]api.HomeFile, total *int64) error {
	if depth > maxMirrorWalkDepth {
		return fmt.Errorf("mirrored settings folder %s exceeds maximum depth %d", rel, maxMirrorWalkDepth)
	}
	dir := "."
	if rel != "" {
		dir = rel
	}
	entries, err := fs.ReadDir(root.FS(), dir)
	if err != nil {
		return fmt.Errorf("read mirrored settings %s: %w", dir, err)
	}
	for _, e := range entries {
		child := e.Name()
		if rel != "" {
			child = rel + "/" + e.Name()
		}
		fi, err := root.Lstat(child)
		if err != nil {
			continue
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			continue
		}
		if fi.IsDir() {
			if err := readMirrorHomeWalk(root, child, depth+1, out, total); err != nil {
				return err
			}
			continue
		}
		if !fi.Mode().IsRegular() {
			continue
		}
		clean, err := api.CheckMirrorHomeRelPath(child)
		if err != nil {
			continue
		}
		if len(*out) >= api.MaxMirrorHomeFiles || fi.Size() > api.MaxMirrorHomeFileBytes || *total+fi.Size() > api.MaxMirrorHomeTotalBytes {
			continue
		}
		data, err := readBoundedRootFile(root, clean, api.MaxMirrorHomeFileBytes)
		if err != nil {
			return fmt.Errorf("read mirrored setting %s: %w", clean, err)
		}
		if int64(len(data)) > api.MaxMirrorHomeFileBytes || *total+int64(len(data)) > api.MaxMirrorHomeTotalBytes {
			continue
		}
		*total += int64(len(data))
		*out = append(*out, api.HomeFile{
			RelPath: clean,
			Data:    data,
			Mode:    uint32(fi.Mode().Perm()),
		})
	}
	return nil
}

func readBoundedRootFile(root *os.Root, clean string, limit int64) ([]byte, error) {
	f, err := root.Open(clean)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", clean, err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", clean, err)
	}
	return b, nil
}

// RefreshMirror updates a stopped session's stored non-secret laptop agent
// settings and git identity so the next start or resume applies them cleanly
// (decision 0061). It refuses running sessions because the live supervisor owns
// manifest writes while the session runs.
func RefreshMirror(a api.MirrorRefreshArgs) error {
	if err := CheckCaller(); err != nil {
		return err
	}
	if !validID(a.ID) {
		return UserError("not_found", "no session "+a.ID, "List sessions to find its ID.")
	}
	unlock, err := lockSession(a.ID)
	if err != nil {
		return err
	}
	defer unlock()

	m, err := LoadManifest(a.ID)
	if err != nil {
		return UserError("not_found", "no session "+a.ID, "List sessions to find its ID.")
	}
	if alive(a.ID) {
		return UserError("agent_running", "cannot refresh mirrored settings while "+m.Name+" is running",
			"Stop the session first, or run resume with --refresh-mirror once it stops.")
	}
	if err := applyMirrorSettingsUpdate(m, a.HomeFiles, a.HomeCleanDirs, a.GitUserName, a.GitUserEmail, true); err != nil {
		return err
	}
	return m.Save()
}

func applyMirrorSettingsUpdate(m *Manifest, files []api.HomeFile, cleanDirs []string, gitName, gitEmail string, replaceEmpty bool) error {
	if m == nil || m.Wall == nil {
		return nil
	}
	if !replaceEmpty && len(files) == 0 && len(cleanDirs) == 0 && gitName == "" && gitEmail == "" {
		return nil
	}
	cleanedDirs, err := saveMirrorHomeFiles(m.ID, files, cleanDirs)
	if err != nil {
		return err
	}
	m.Wall.MirrorCleanDirs = cleanedDirs
	if replaceEmpty || strings.TrimSpace(gitName) != "" {
		m.Wall.GitUserName = api.CleanGitIdentityValue(gitName)
	}
	if replaceEmpty || strings.TrimSpace(gitEmail) != "" {
		m.Wall.GitUserEmail = api.CleanGitIdentityValue(gitEmail)
	}
	return nil
}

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
	entries, err := fs.ReadDir(srcRoot.FS(), srcRel)
	if err != nil {
		return fmt.Errorf("read staged folder %s: %w", srcRel, err)
	}
	for _, e := range entries {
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
			continue
		}
		if fi.IsDir() {
			if err := dstRoot.MkdirAll(childDst, 0o700); err != nil {
				return fmt.Errorf("create folder %s: %w", childDst, err)
			}
			if err := copyStageTreeWalk(srcRoot, childSrc, dstRoot, childDst, refuseGit, depth+1, budget); err != nil {
				return err
			}
			continue
		}
		if !fi.Mode().IsRegular() {
			continue
		}
		budget.bytes += fi.Size()
		if budget.bytes > maxStageCopyBytes {
			return UserError("cp_too_big", fmt.Sprintf("staged files exceed the %d-byte limit", maxStageCopyBytes), "Reduce staged file size and try again.")
		}
		if err := copyFileBetweenRoots(srcRoot, childSrc, dstRoot, childDst, fi.Mode().Perm()); err != nil {
			return err
		}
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
