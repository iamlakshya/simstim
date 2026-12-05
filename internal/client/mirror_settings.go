package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

// CollectAgentSettings reads the non-secret laptop settings declared in the
// agent table (SettingsMirror) for agentKind under homeDir. It stays inside
// os.OpenRoot(homeDir), skips symlinks and non-regular files, and never reads
// credential files or private folders (decision 0061).
func CollectAgentSettings(homeDir, agentKind string) (files []api.HomeFile, cleanDirs []string, err error) {
	return collectAgentSettingsForHome(homeDir, agentKind, false)
}

func homeDirFromContext(ctx context.Context) (homeDir string, explicit bool) {
	if st := explicitStoreFromContext(ctx); st != nil {
		return st.HomeDir(), true
	}
	h, _ := os.UserHomeDir()
	return h, false
}

func collectAgentSettingsForHome(homeDir, agentKind string, explicitHome bool) (files []api.HomeFile, cleanDirs []string, err error) {
	if homeDir == "" && !explicitHome {
		homeDir, _ = os.UserHomeDir()
	}
	if homeDir == "" {
		return nil, nil, nil
	}
	agent, known := agents.Find(agentKind)
	if !known {
		return nil, nil, nil
	}
	spec := agent.SettingsMirror
	if spec == nil || (len(spec.Files) == 0 && len(spec.Dirs) == 0) {
		return nil, nil, nil
	}
	for _, rawDir := range spec.Dirs {
		if clean, perr := api.CheckMirrorHomeRelPath(rawDir); perr == nil && !slices.Contains(cleanDirs, clean) {
			cleanDirs = append(cleanDirs, clean)
		}
	}
	sort.Strings(cleanDirs)

	root, err := os.OpenRoot(homeDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, cleanDirs, nil
		}
		return nil, nil, fmt.Errorf("open home folder %s: %w", CleanPath(homeDir), err)
	}
	defer root.Close()

	realHome, err := filepath.EvalSymlinks(homeDir)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve home folder %s: %w", CleanPath(homeDir), err)
	}
	var folders []privateFolder
	if explicitHome {
		folders = privateFolderInfosAt(homeDir)
	} else {
		folders, err = privateFolderInfos()
		if err != nil {
			return nil, nil, fmt.Errorf("check private folders: %w", err)
		}
		folders = append(folders, privateFolderInfosAt(homeDir)...)
	}
	baseDir, why, err := openCheckedBaseDir(realHome, folders)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, cleanDirs, nil
		}
		return nil, nil, fmt.Errorf("open home folder %s: %w", CleanPath(homeDir), err)
	}
	if why != "" {
		return nil, nil, mirrorRefusedUploadError(homeDir, why)
	}
	defer baseDir.Close()

	col := &mirrorSettingsCollector{
		homeDir:   homeDir,
		agentKind: agentKind,
		root:      root,
		baseDir:   baseDir,
		seen:      map[string]bool{},
	}
	for _, rel := range spec.Files {
		if err := col.addFile(rel); err != nil {
			return nil, nil, err
		}
	}
	for _, dir := range cleanDirs {
		if err := col.walkDir(dir, 0); err != nil {
			return nil, nil, err
		}
	}

	sort.Slice(col.files, func(i, j int) bool { return col.files[i].RelPath < col.files[j].RelPath })
	return col.files, cleanDirs, nil
}

const maxMirrorSettingsVisited = api.MaxMirrorHomeFiles * 4

type mirrorSettingsCollector struct {
	homeDir   string
	agentKind string
	root      *os.Root
	baseDir   *checkedBaseDir
	seen      map[string]bool
	visited   int
	files     []api.HomeFile
	total     int64
}

func (c *mirrorSettingsCollector) statInRoot(rel string) (fs.FileInfo, bool, error) {
	fi, err := c.root.Lstat(rel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("inspect mirrored setting %s: %w", rel, err)
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return nil, false, nil
	}
	return fi, true, nil
}

func (c *mirrorSettingsCollector) addFile(rel string) error {
	clean, perr := api.CheckMirrorHomeRelPath(rel)
	if perr != nil || c.seen[clean] {
		// Refused or disallowed path is intentionally skipped.
		return nil
	}
	fi, ok, err := c.statInRoot(clean)
	if err != nil {
		return err
	}
	if !ok || !fi.Mode().IsRegular() {
		return nil
	}
	if privateRelPath(clean) != "" {
		return nil
	}
	f, st, why, err := c.baseDir.openRegular(clean)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read mirrored setting %s: %w", clean, err)
	}
	if why != "" {
		return nil
	}
	defer f.Close()
	if err := c.checkCaps(clean, st.Size()); err != nil {
		return err
	}
	rem := min(api.MaxMirrorHomeFileBytes, api.MaxMirrorHomeTotalBytes-c.total)
	if rem < 0 {
		rem = 0
	}
	data, err := io.ReadAll(io.LimitReader(f, rem+1))
	if err != nil {
		return fmt.Errorf("read mirrored setting %s: %w", clean, err)
	}
	if err := c.checkCaps(clean, int64(len(data))); err != nil {
		return err
	}
	data, err = sandbox.SanitizeMirrorHomeFileData(clean, data)
	if err != nil {
		return mirrorClientPathErr(err)
	}
	if err := c.checkCaps(clean, int64(len(data))); err != nil {
		return err
	}
	c.seen[clean] = true
	c.total += int64(len(data))
	c.files = append(c.files, api.HomeFile{
		RelPath: clean,
		Data:    data,
		Mode:    uint32(st.Mode().Perm()),
	})
	return nil
}

func (c *mirrorSettingsCollector) checkCaps(clean string, size int64) error {
	if len(c.files)+1 > api.MaxMirrorHomeFiles {
		return &UserError{
			Msg:  fmt.Sprintf("mirrored %s settings hold more than %d files", c.agentKind, api.MaxMirrorHomeFiles),
			Hint: "Remove unused files from your agent settings folders.",
			Code: "mirror_settings_too_big",
			Kind: KindRefused,
		}
	}
	if size > api.MaxMirrorHomeFileBytes {
		return &UserError{
			Msg:  fmt.Sprintf("mirrored setting %s is %s, above the %s limit", clean, formatCopySize(size), formatCopySize(api.MaxMirrorHomeFileBytes)),
			Hint: "Keep agent settings files under 1 MiB.",
			Code: "mirror_settings_too_big",
			Kind: KindRefused,
		}
	}
	if c.total+size > api.MaxMirrorHomeTotalBytes {
		return &UserError{
			Msg:  fmt.Sprintf("mirrored %s settings exceed the %s total limit", c.agentKind, formatCopySize(api.MaxMirrorHomeTotalBytes)),
			Hint: "Keep agent settings folders under 2 MiB in total.",
			Code: "mirror_settings_too_big",
			Kind: KindRefused,
		}
	}
	return nil
}

func (c *mirrorSettingsCollector) walkDir(rel string, depth int) error {
	if depth > defaultWalkMaxDepth {
		return &UserError{
			Msg:  fmt.Sprintf("mirrored %s settings folders exceed maximum depth (%d)", c.agentKind, defaultWalkMaxDepth),
			Hint: "Flatten deeply nested folders under your agent settings directory.",
			Code: "mirror_settings_too_big",
			Kind: KindRefused,
		}
	}
	fi, ok, err := c.statInRoot(rel)
	if err != nil {
		return err
	}
	if !ok || !fi.IsDir() {
		return nil
	}
	err = forEachRootDirEntryIn(c.root, rel, "read mirrored settings folder", func(e fs.DirEntry) error {
		c.visited++
		if c.visited > maxMirrorSettingsVisited {
			return &UserError{
				Msg:  fmt.Sprintf("mirrored %s settings folders hold more than %d entries", c.agentKind, maxMirrorSettingsVisited),
				Hint: "Remove unused files or subfolders from your agent settings directories.",
				Code: "mirror_settings_too_big",
				Kind: KindRefused,
			}
		}
		child := rel + "/" + e.Name()
		if _, perr := api.CheckMirrorHomeRelPath(child); perr != nil {
			return nil //nolint:nilerr // forbidden or private paths are intentionally skipped during settings mirroring
		}
		cfi, ok, err := c.statInRoot(child)
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
		if cfi.IsDir() {
			return c.walkDir(child, depth+1)
		}
		if cfi.Mode().IsRegular() {
			return c.addFile(child)
		}
		return nil
	})
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// ReadLocalGitIdentity reads git user.name and user.email on this laptop with
// hooks and fsmonitor disabled. When dir is empty or has no repository-local
// override, it falls back to the user's global git config.
func ReadLocalGitIdentity(ctx context.Context, dir string) (name, email string) {
	if _, err := exec.LookPath("git"); err != nil {
		return "", ""
	}
	gctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	readKey := func(key string) string {
		if dir != "" {
			if out, err := seedGitOut(gctx, dir, nil, "config", key); err == nil {
				if v := api.CleanGitIdentityValue(out); v != "" {
					return v
				}
			}
		}
		if out, err := seedGitOut(gctx, ".", nil, "config", "--global", key); err == nil {
			return api.CleanGitIdentityValue(out)
		}
		return ""
	}
	return readKey("user.name"), readKey("user.email")
}

// PrepareMirrorRefresh gathers fresh non-secret laptop agent settings and git
// identity for refreshing an existing mirrored session on start or resume.
func PrepareMirrorRefresh(ctx context.Context, localDir, agentKind string) (api.MirrorRefreshArgs, error) {
	homeDir, explicitHome := homeDirFromContext(ctx)
	files, cleanDirs, err := collectAgentSettingsForHome(homeDir, agentKind, explicitHome)
	if err != nil {
		return api.MirrorRefreshArgs{}, err
	}
	name, email := ReadLocalGitIdentity(ctx, localDir)
	return api.MirrorRefreshArgs{
		HomeFiles:     files,
		HomeCleanDirs: cleanDirs,
		GitUserName:   name,
		GitUserEmail:  email,
	}, nil
}
