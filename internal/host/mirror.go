package host

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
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
func saveMirrorHomeFiles(id string, files []api.HomeFile, cleanDirs []string) ([]string, error) {
	if err := api.ValidateMirrorHomeFiles(files, cleanDirs); err != nil {
		return nil, mirrorPathError(err)
	}
	cleanedDirs, err := cleanMirrorDirs(cleanDirs)
	if err != nil {
		return nil, err
	}
	dst := mirrorHomeDir(id)
	if err := os.RemoveAll(dst); err != nil {
		return nil, fmt.Errorf("clear mirrored settings: %w", err)
	}
	if len(files) == 0 {
		return cleanedDirs, nil
	}
	if err := paths.EnsurePrivateDir(dst); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dst)
	if err != nil {
		return nil, fmt.Errorf("open mirrored settings folder: %w", err)
	}
	defer root.Close()
	for _, f := range files {
		clean, err := api.CheckMirrorHomeRelPath(f.RelPath)
		if err != nil {
			return nil, mirrorPathError(err)
		}
		data, err := api.SanitizeMirrorHomeFileData(clean, f.Data)
		if err != nil {
			return nil, mirrorPathError(err)
		}
		if dir := path.Dir(clean); dir != "." && dir != "" {
			if err := root.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("create mirrored settings folder %s: %w", dir, err)
			}
		}
		mode := fs.FileMode(0o600)
		if f.Mode&0o111 != 0 {
			mode = 0o700
		}
		if err := root.WriteFile(clean, data, mode); err != nil {
			return nil, fmt.Errorf("write mirrored setting %s: %w", clean, err)
		}
	}
	return cleanedDirs, nil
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
	if err := readMirrorHomeWalk(root, "", &files, &total); err != nil {
		return nil, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].RelPath < files[j].RelPath })
	return files, nil
}

func readMirrorHomeWalk(root *os.Root, rel string, out *[]api.HomeFile, total *int64) error {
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
			if err := readMirrorHomeWalk(root, child, out, total); err != nil {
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
		data, err := root.ReadFile(clean)
		if err != nil {
			return fmt.Errorf("read mirrored setting %s: %w", clean, err)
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

// RefreshMirror updates a session's stored non-secret laptop agent settings and
// git identity so the next start or resume applies them cleanly (decision 0061).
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

func applyMirrorWorkspaceCopy(m *Manifest, stageDir string, ws *api.WorkspaceCopySpec) error {
	if ws == nil {
		return nil
	}
	rel, err := cleanStageRel(ws.StageRel)
	if err != nil {
		return err
	}
	stageRoot, err := os.OpenRoot(stageDir)
	if err != nil {
		return UserError("upload", "staged workspace files are missing", "Run the command again.")
	}
	defer stageRoot.Close()

	st, err := stageRoot.Lstat(rel)
	if err != nil || !st.IsDir() || st.Mode()&fs.ModeSymlink != 0 {
		return UserError("upload", "staged workspace folder is missing", "Run the command again.")
	}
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

// copyStageTreeToRoot copies regular files and directories from srcRoot/srcRel
// into dstRoot/dstRel without following symlinks. When refuseGit is true, any
// ".git" path segment is refused so untracked files can never touch git metadata.
func copyStageTreeToRoot(srcRoot *os.Root, srcRel string, dstRoot *os.Root, dstRel string, refuseGit bool) error {
	entries, err := fs.ReadDir(srcRoot.FS(), srcRel)
	if err != nil {
		return fmt.Errorf("read staged folder %s: %w", srcRel, err)
	}
	for _, e := range entries {
		name := e.Name()
		if refuseGit && strings.EqualFold(name, ".git") {
			return UserError("seed_failed", "refused staged untracked file inside .git", "Remove .git from untracked files and try again.")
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
			if err := copyStageTreeToRoot(srcRoot, childSrc, dstRoot, childDst, refuseGit); err != nil {
				return err
			}
			continue
		}
		if !fi.Mode().IsRegular() {
			continue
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
