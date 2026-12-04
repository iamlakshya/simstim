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

const maxMirrorWalkDepth = 32

var (
	maxMirrorWalkEntries = 10_000
	errMirrorHomeFull    = errors.New("mirrored settings file limit reached")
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
func saveMirrorHomeFiles(id string, files []api.HomeFile) error {
	if err := api.ValidateMirrorHomeFiles(files, nil); err != nil {
		return mirrorPathError(err)
	}
	dst := mirrorHomeDir(id)
	if len(files) == 0 {
		if err := os.RemoveAll(dst); err != nil {
			return fmt.Errorf("clear mirrored settings: %w", err)
		}
		return nil
	}
	sessDir := paths.SessionDir(id)
	if err := paths.EnsurePrivateDir(sessDir); err != nil {
		return err
	}
	tmpDir, err := os.MkdirTemp(sessDir, ".mirror-home-tmp-*")
	if err != nil {
		return fmt.Errorf("create mirrored settings staging folder: %w", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.RemoveAll(tmpDir)
		}
	}()
	if err := writeMirrorHomeStage(tmpDir, files); err != nil {
		return err
	}
	if err := swapDirAtomic(tmpDir, dst, sessDir, ".mirror-home-old-"); err != nil {
		return fmt.Errorf("install mirrored settings: %w", err)
	}
	cleanupTmp = false
	return nil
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
		_ = removeSessionDir(backup)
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
	visited := 0
	if err := readMirrorHomeWalk(root, "", 0, &visited, &files, &total); err != nil && !errors.Is(err, errMirrorHomeFull) {
		return nil, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].RelPath < files[j].RelPath })
	return files, nil
}

func readMirrorHomeWalk(root *os.Root, rel string, depth int, visited *int, out *[]api.HomeFile, total *int64) error {
	if len(*out) >= api.MaxMirrorHomeFiles {
		return errMirrorHomeFull
	}
	if depth > maxMirrorWalkDepth {
		return fmt.Errorf("mirrored settings folder %s exceeds maximum depth %d", rel, maxMirrorWalkDepth)
	}
	dir := "."
	if rel != "" {
		dir = rel
	}
	err := readDirBatchInRoot(root, dir, func(e fs.DirEntry) error {
		return readMirrorHomeEntry(root, rel, e.Name(), depth, visited, out, total)
	})
	if err != nil {
		if errors.Is(err, errMirrorHomeFull) {
			return err
		}
		return fmt.Errorf("read mirrored settings %s: %w", dir, err)
	}
	return nil
}

func readMirrorHomeEntry(root *os.Root, rel, name string, depth int, visited *int, out *[]api.HomeFile, total *int64) error {
	if len(*out) >= api.MaxMirrorHomeFiles {
		return errMirrorHomeFull
	}
	*visited++
	if *visited > maxMirrorWalkEntries {
		return fmt.Errorf("mirrored settings folder exceeds maximum entry count (%d)", maxMirrorWalkEntries)
	}
	child := name
	if rel != "" {
		child = rel + "/" + name
	}
	fi, lerr := root.Lstat(child)
	if lerr != nil || fi.Mode()&fs.ModeSymlink != 0 {
		return nil //nolint:nilerr // skip vanished or unreadable individual entries during mirrored settings scan
	}
	if fi.IsDir() {
		return readMirrorHomeWalk(root, child, depth+1, visited, out, total)
	}
	if !fi.Mode().IsRegular() {
		return nil
	}
	clean, perr := api.CheckMirrorHomeRelPath(child)
	if perr != nil {
		return nil //nolint:nilerr // skip disallowed relative paths during mirrored settings scan
	}
	if fi.Size() > api.MaxMirrorHomeFileBytes || *total+fi.Size() > api.MaxMirrorHomeTotalBytes {
		return nil
	}
	data, err := readBoundedRootFile(root, clean, api.MaxMirrorHomeFileBytes)
	if err != nil {
		return fmt.Errorf("read mirrored setting %s: %w", clean, err)
	}
	if int64(len(data)) > api.MaxMirrorHomeFileBytes || *total+int64(len(data)) > api.MaxMirrorHomeTotalBytes {
		return nil
	}
	*total += int64(len(data))
	*out = append(*out, api.HomeFile{
		RelPath: clean,
		Data:    data,
		Mode:    uint32(fi.Mode().Perm()),
	})
	if len(*out) >= api.MaxMirrorHomeFiles {
		return errMirrorHomeFull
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
	staged, err := stageMirrorSettingsUpdate(m, files, cleanDirs, gitName, gitEmail, replaceEmpty)
	if err != nil {
		return err
	}
	defer staged.cleanup()
	return staged.commit()
}

type stagedMirrorUpdate struct {
	id       string
	tmpDir   string
	clearDir bool
	active   bool
}

func (s *stagedMirrorUpdate) commit() error {
	if s == nil || !s.active {
		return nil
	}
	dst := mirrorHomeDir(s.id)
	if s.clearDir {
		if err := os.RemoveAll(dst); err != nil {
			return fmt.Errorf("clear mirrored settings: %w", err)
		}
		s.active = false
		return nil
	}
	if err := swapDirAtomic(s.tmpDir, dst, paths.SessionDir(s.id), ".mirror-home-old-"); err != nil {
		return fmt.Errorf("install mirrored settings: %w", err)
	}
	s.tmpDir = ""
	s.active = false
	return nil
}

func (s *stagedMirrorUpdate) cleanup() {
	if s != nil && s.tmpDir != "" {
		_ = os.RemoveAll(s.tmpDir)
		s.tmpDir = ""
	}
}

// stageMirrorSettingsUpdate validates and stages mirror-home changes into a
// sibling temporary directory and updates m.Wall in memory without touching
// mirror-home on disk until commit is called (Agy #10).
func stageMirrorSettingsUpdate(m *Manifest, files []api.HomeFile, cleanDirs []string, gitName, gitEmail string, replaceEmpty bool) (*stagedMirrorUpdate, error) {
	if m == nil || m.Wall == nil {
		return &stagedMirrorUpdate{}, nil
	}
	hasGitName := strings.TrimSpace(gitName) != ""
	hasGitEmail := strings.TrimSpace(gitEmail) != ""
	if !replaceEmpty && len(files) == 0 && len(cleanDirs) == 0 && !hasGitName && !hasGitEmail {
		return &stagedMirrorUpdate{}, nil
	}
	if err := api.ValidateMirrorHomeFiles(files, cleanDirs); err != nil {
		return nil, mirrorPathError(err)
	}
	cleanedDirs, err := cleanMirrorDirs(cleanDirs)
	if err != nil {
		return nil, err
	}
	st := &stagedMirrorUpdate{id: m.ID}
	if len(files) > 0 {
		sessDir := paths.SessionDir(m.ID)
		if err := paths.EnsurePrivateDir(sessDir); err != nil {
			return nil, err
		}
		tmpDir, err := os.MkdirTemp(sessDir, ".mirror-home-tmp-*")
		if err != nil {
			return nil, fmt.Errorf("create mirrored settings staging folder: %w", err)
		}
		if err := writeMirrorHomeStage(tmpDir, files); err != nil {
			_ = os.RemoveAll(tmpDir)
			return nil, err
		}
		st.tmpDir = tmpDir
		st.active = true
	} else if replaceEmpty {
		st.clearDir = true
		st.active = true
	}
	if replaceEmpty || len(cleanDirs) > 0 {
		m.Wall.MirrorCleanDirs = cleanedDirs
	}
	if replaceEmpty || hasGitName {
		m.Wall.GitUserName = api.CleanGitIdentityValue(gitName)
	}
	if replaceEmpty || hasGitEmail {
		m.Wall.GitUserEmail = api.CleanGitIdentityValue(gitEmail)
	}
	return st, nil
}
