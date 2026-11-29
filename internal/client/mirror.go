package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

// MirrorMode describes how a laptop folder is mirrored into a session's disk.
type MirrorMode string

const (
	// MirrorModeGit seeds a git repository as a bundle plus its uncommitted
	// changes as a patch and non-ignored untracked files (preserving real HEAD).
	MirrorModeGit MirrorMode = "git"
	// MirrorModeCopy copies a non-git folder (or unborn repository) within cp_max.
	MirrorModeCopy MirrorMode = "copy"
)

// PreparedMirrorSeed holds a git repo bundle, optional uncommitted binary patch,
// and non-ignored untracked files ready to upload to a session's staging folder.
type PreparedMirrorSeed struct {
	Name           string
	Branch         string
	Detached       bool
	Origin         string
	UserName       string
	UserEmail      string
	BundlePath     string
	BundleSize     int64
	PatchPath      string
	PatchSize      int64
	UntrackedTop   string
	UntrackedFiles []string
	UntrackedBytes int64
	Skipped        []string
}

// PreparedMirror holds all laptop inputs prepared to mirror localDir into a
// sandbox session (decision 0061). Call Cleanup when finished.
type PreparedMirror struct {
	dir            string
	Mode           MirrorMode
	LocalDir       string
	GuestHome      string
	WorkspaceGuest string
	GuestCwd       string
	DefaultName    string
	RepoOrigin     string
	Seed           *PreparedMirrorSeed
	CopyDir        string
	CopyMax        int64
	CopyBytes      int64
	CopySkipped    []string
	CopyItems      []CopyInItem
	CopyInMax      int64
	HomeFiles      []api.HomeFile
	HomeCleanDirs  []string
	GitUserName    string
	GitUserEmail   string
	SandboxFile    *api.RepoSandboxFile
}

// Cleanup removes temporary bundle and patch files created by PrepareMirrorFolder.
func (p *PreparedMirror) Cleanup() {
	if p != nil && p.dir != "" {
		_ = os.RemoveAll(p.dir)
	}
}

// PrepareMirrorFolder prepares a laptop folder for mirroring into a session on
// h: a git repository as a bundle plus uncommitted patch and untracked files,
// or any other folder by copy within cp_max, alongside the agent's non-secret
// laptop settings and git identity (decision 0061).
func PrepareMirrorFolder(ctx context.Context, localDir, agentKind string, settings Settings, h Host, out io.Writer) (*PreparedMirror, error) {
	if out == nil {
		out = io.Discard
	}
	if strings.TrimSpace(localDir) == "" {
		localDir = "."
	}
	homeDir, _ := os.UserHomeDir()
	absDir, err := expandLaptopPath(localDir, homeDir)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(absDir)
	if err != nil {
		return nil, &UserError{
			Msg:  fmt.Sprintf("cannot open %s: %v", CleanPath(localDir), err),
			Hint: "Run from an existing folder on this laptop.",
			Code: "cp_not_found",
			Kind: KindNotFound,
		}
	}
	if !st.IsDir() {
		return nil, &UserError{
			Msg:  CleanPath(localDir) + " is not a folder",
			Hint: "Run from a project folder on this laptop.",
			Code: "bad_path",
			Kind: KindUsage,
		}
	}
	if why := CheckSensitiveLocalPath(absDir); why != "" {
		return nil, &UserError{
			Msg:  fmt.Sprintf("refused to mirror %s: %s", CleanPath(absDir), why),
			Hint: "Run inside a project folder rather than a private folder.",
			Code: "copy_sensitive",
			Kind: KindRefused,
		}
	}

	sizes, err := ResolveSandboxSizes(settings, h)
	if err != nil {
		return nil, err
	}
	homeFiles, cleanDirs, err := CollectAgentSettings(homeDir, agentKind)
	if err != nil {
		return nil, err
	}
	gitName, gitEmail := ReadLocalGitIdentity(ctx, absDir)

	tmpDir, err := os.MkdirTemp("", brand.Name+"-mirror-*")
	if err != nil {
		return nil, fmt.Errorf("create mirror temp folder: %w", err)
	}
	pm := &PreparedMirror{
		dir:           tmpDir,
		LocalDir:      absDir,
		CopyMax:       sizes.CPMax,
		HomeFiles:     homeFiles,
		HomeCleanDirs: cleanDirs,
		GitUserName:   gitName,
		GitUserEmail:  gitEmail,
	}
	ok := false
	defer func() {
		if !ok {
			pm.Cleanup()
		}
	}()

	if top, hasHead := detectMirrorGitRepo(ctx, absDir); hasHead {
		wsLocal, relSub := logicalWorkspaceRoot(top, absDir)
		guestHome, wsGuest, guestCwd, perr := resolveMirrorGuestPaths(homeDir, wsLocal, relSub)
		if perr != nil {
			return nil, perr
		}
		sf, sfErr := readLaptopSandboxFile(wsLocal, top)
		if sfErr != nil {
			return nil, sfErr
		}
		seed, serr := prepareMirrorGitSeed(ctx, top, tmpDir, sizes.SeedMax, sizes.CPMax, gitName, gitEmail, out)
		if serr != nil {
			return nil, serr
		}
		pm.Mode = MirrorModeGit
		pm.GuestHome = guestHome
		pm.WorkspaceGuest = wsGuest
		pm.GuestCwd = guestCwd
		pm.DefaultName = seed.Name
		if seed.Origin != "" {
			pm.RepoOrigin = api.NormalizeRepoOrigin(seed.Origin)
		}
		pm.Seed = seed
		pm.SandboxFile = sf
		if seed.UserName != "" {
			pm.GitUserName = seed.UserName
		}
		if seed.UserEmail != "" {
			pm.GitUserEmail = seed.UserEmail
		}
		ok = true
		return pm, nil
	}

	guestHome, wsGuest, guestCwd, perr := resolveMirrorGuestPaths(homeDir, absDir, "")
	if perr != nil {
		return nil, perr
	}
	sf, sfErr := readLaptopSandboxFile(absDir, absDir)
	if sfErr != nil {
		return nil, sfErr
	}
	totalBytes, skipped, cerr := validateMirrorCopyDir(absDir, sizes.CPMax, DefaultCPMaxEntries)
	if cerr != nil {
		return nil, cerr
	}
	pm.Mode = MirrorModeCopy
	pm.GuestHome = guestHome
	pm.WorkspaceGuest = wsGuest
	pm.GuestCwd = guestCwd
	pm.DefaultName = filepath.Base(absDir)
	pm.CopyDir = absDir
	pm.CopyBytes = totalBytes
	pm.CopySkipped = skipped
	pm.SandboxFile = sf
	ok = true
	return pm, nil
}

// readLaptopSandboxFile reads .<name>/sandbox.toml from top on the laptop with
// the same root-confined regular-file and 1 MiB checks used by the host.
func readLaptopSandboxFile(repo, top string) (*api.RepoSandboxFile, error) {
	sf, err := sandbox.ReadRepoFile(repo, top)
	if err == nil {
		return sf, nil
	}
	var rfe *sandbox.RepoFileError
	if errors.As(err, &rfe) {
		return nil, &UserError{
			Msg:  rfe.Msg,
			Hint: rfe.Hint,
			Code: api.CodeSandboxFileInvalid,
			Kind: KindRefused,
		}
	}
	return nil, &UserError{
		Msg:  err.Error(),
		Hint: "Make " + sandbox.RepoFileRel() + " a readable regular file inside the repository.",
		Code: api.CodeSandboxFileInvalid,
		Kind: KindRefused,
	}
}

func detectMirrorGitRepo(ctx context.Context, absDir string) (top string, hasHead bool) {
	if _, err := exec.LookPath("git"); err != nil {
		return "", false
	}
	out, err := seedGitOut(ctx, absDir, nil, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", false
	}
	top = strings.TrimSpace(out)
	if top == "" {
		return "", false
	}
	if _, err := seedGitOut(ctx, top, nil, "rev-parse", "--verify", "HEAD"); err != nil {
		return "", false
	}
	return top, true
}

// logicalWorkspaceRoot computes the user-facing workspace root matching absDir
// (handling symlinked parent directories such as /var -> /private/var on macOS)
// and the clean slash-separated relative subdirectory from root to absDir.
func logicalWorkspaceRoot(gitTop, absDir string) (wsRoot, relSub string) {
	realTop, err1 := filepath.EvalSymlinks(gitTop)
	realDir, err2 := filepath.EvalSymlinks(absDir)
	if err1 != nil {
		realTop = gitTop
	}
	if err2 != nil {
		realDir = absDir
	}
	rel, err := filepath.Rel(realTop, realDir)
	if err != nil || rel == "." || rel == "" || strings.HasPrefix(rel, "..") {
		return filepath.Clean(absDir), ""
	}
	relSlash := filepath.ToSlash(rel)
	// Walk up len(segments) from logical absDir so wsRoot preserves the user's
	// logical path prefix instead of switching to /private/... on macOS.
	ws := filepath.Clean(absDir)
	for range strings.Split(relSlash, "/") {
		ws = filepath.Dir(ws)
	}
	return ws, relSlash
}

func resolveMirrorGuestPaths(homeDir, wsLocal, relSub string) (guestHome, wsGuest, guestCwd string, err error) {
	slashHome := filepath.ToSlash(filepath.Clean(homeDir))
	slashWS := filepath.ToSlash(filepath.Clean(wsLocal))
	if !strings.HasPrefix(slashHome, "/") || !strings.HasPrefix(slashWS, "/") {
		// Non-POSIX laptop paths (such as Windows drive paths) fall back to
		// /home/agent and /work/<base> inside the Linux sandbox.
		guestHome = api.DefaultGuestHome
		base := filepath.Base(wsLocal)
		if base == "" || base == "." || base == "/" {
			base = "project"
		}
		wsGuest = path.Join("/work", base)
		guestCwd = wsGuest
		if relSub != "" {
			guestCwd = path.Join(wsGuest, relSub)
		}
		return guestHome, wsGuest, guestCwd, nil
	}
	guestHome, err = api.CheckGuestHomePath(slashHome)
	if err != nil {
		return "", "", "", mirrorClientPathErr(err)
	}
	wsGuest, err = api.CheckGuestWorkspacePath(slashWS, guestHome)
	if err != nil {
		return "", "", "", mirrorClientPathErr(err)
	}
	rawCwd := wsGuest
	if relSub != "" {
		rawCwd = path.Join(wsGuest, relSub)
	}
	guestCwd, err = api.CheckGuestCwd(rawCwd, wsGuest)
	if err != nil {
		return "", "", "", mirrorClientPathErr(err)
	}
	return guestHome, wsGuest, guestCwd, nil
}

func mirrorClientPathErr(err error) error {
	msg, hint := err.Error(), "Run inside a project folder on this laptop."
	if before, after, ok := strings.Cut(msg, ". Try: "); ok {
		msg, hint = before, after
	}
	return &UserError{Msg: msg, Hint: hint, Code: "bad_path", Kind: KindUsage}
}

func prepareMirrorGitSeed(ctx context.Context, top, tmpDir string, seedMax, cpMax int64, fallbackName, fallbackEmail string, out io.Writer) (*PreparedMirrorSeed, error) {
	if seedMax <= 0 {
		seedMax = DefaultSeedMaxBytes
	}
	if cpMax <= 0 {
		cpMax = DefaultCPMaxBytes
	}
	name := filepath.Base(top)
	branch, detached := "HEAD", true
	bundleRef := "HEAD"
	if b, err := seedGitOut(ctx, top, nil, "symbolic-ref", "--quiet", "--short", "HEAD"); err == nil && strings.TrimSpace(b) != "" {
		branch = strings.TrimSpace(b)
		detached = false
		bundleRef = "refs/heads/" + branch
	}

	origin, _ := seedGitOut(ctx, top, nil, "remote", "get-url", "origin")
	userName, _ := seedGitOut(ctx, top, nil, "config", "user.name")
	userEmail, _ := seedGitOut(ctx, top, nil, "config", "user.email")
	userName = api.CleanGitIdentityValue(userName)
	userEmail = api.CleanGitIdentityValue(userEmail)
	if userName == "" {
		userName = fallbackName
	}
	if userEmail == "" {
		userEmail = fallbackEmail
	}

	bundlePath := filepath.Join(tmpDir, "mirror.bundle")
	if _, err := seedGitOut(ctx, top, nil, "bundle", "create", bundlePath, bundleRef); err != nil {
		return nil, &UserError{
			Msg:  fmt.Sprintf("could not bundle %s: %v", CleanPath(top), CleanLine(err.Error())),
			Hint: "Check the repository with git status and try again.",
			Code: "seed_failed",
		}
	}
	bst, err := os.Stat(bundlePath)
	if err != nil {
		return nil, fmt.Errorf("stat mirror bundle: %w", err)
	}
	if bst.Size() > seedMax {
		return nil, &UserError{
			Msg:  fmt.Sprintf("seed bundle for %s is %s, above the %s limit", name, formatCopySize(bst.Size()), formatCopySize(seedMax)),
			Hint: "Raise [sandbox] seed_max in config.toml, or clone the repository directly on the host.",
			Code: "seed_too_big",
			Kind: KindRefused,
		}
	}

	// Refuse newly staged sensitive files (such as `git add .env`).
	if addedRaw, err := seedGitBytes(ctx, top, nil, "diff", "--name-only", "-z", "--diff-filter=A", "HEAD"); err == nil {
		for _, rel := range splitNULPaths(addedRaw) {
			full := filepath.Join(top, filepath.FromSlash(rel))
			if why := CheckSensitiveLocalPath(full); why != "" {
				return nil, &UserError{
					Msg:  fmt.Sprintf("refused to mirror staged file %s: %s", CleanPath(rel), why),
					Hint: "Unstage private files or pass secrets through [secrets] instead.",
					Code: "copy_sensitive",
					Kind: KindRefused,
				}
			}
		}
	}

	// Capture uncommitted tracked changes (staged and unstaged) as a binary patch
	// so the sandbox starts on the real HEAD without creating a fake WIP commit.
	patchBytes, err := seedGitBytes(ctx, top, nil, "-c", "diff.mnemonicPrefix=false", "-c", "diff.noprefix=false", "diff", "--binary", "--no-ext-diff", "--no-textconv", "HEAD")
	if err != nil {
		return nil, &UserError{
			Msg:  fmt.Sprintf("could not diff uncommitted changes in %s: %v", CleanPath(top), CleanLine(err.Error())),
			Hint: "Check the repository with git status and try again.",
			Code: "seed_failed",
		}
	}
	var patchPath string
	patchSize := int64(len(patchBytes))
	if patchSize > cpMax {
		return nil, mirrorDirtyTooBigError(patchSize, cpMax)
	}
	if patchSize > 0 {
		patchPath = filepath.Join(tmpDir, "uncommitted.patch")
		if err := os.WriteFile(patchPath, patchBytes, 0o600); err != nil {
			return nil, fmt.Errorf("write mirror patch: %w", err)
		}
	}

	untrackedFiles, skipped, untrackedBytes, err := collectMirrorUntracked(ctx, top, patchSize, cpMax)
	if err != nil {
		return nil, err
	}
	if len(untrackedFiles) > 0 {
		fmt.Fprintf(out, "Sending %d untracked file(s) from %s.\n", len(untrackedFiles), name)
	}

	return &PreparedMirrorSeed{
		Name:           name,
		Branch:         branch,
		Detached:       detached,
		Origin:         strings.TrimSpace(origin),
		UserName:       userName,
		UserEmail:      userEmail,
		BundlePath:     bundlePath,
		BundleSize:     bst.Size(),
		PatchPath:      patchPath,
		PatchSize:      patchSize,
		UntrackedTop:   top,
		UntrackedFiles: untrackedFiles,
		UntrackedBytes: untrackedBytes,
		Skipped:        skipped,
	}, nil
}

func collectMirrorUntracked(ctx context.Context, top string, patchSize, cpMax int64) (files, skipped []string, totalBytes int64, err error) {
	untrackedRaw, err := seedGitBytes(ctx, top, nil, "ls-files", "-z", "--others", "--exclude-standard")
	if err != nil {
		return nil, nil, 0, fmt.Errorf("list untracked files in %s: %w", top, err)
	}
	candidates := splitNULPaths(untrackedRaw)
	sort.Strings(candidates)

	repoRoot, err := os.OpenRoot(top)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("open repository %s: %w", top, err)
	}
	defer repoRoot.Close()

	for _, rel := range candidates {
		full := filepath.Join(top, filepath.FromSlash(rel))
		if why := CheckSensitiveLocalPath(full); why != "" {
			return nil, nil, 0, &UserError{
				Msg:  fmt.Sprintf("refused to mirror untracked file %s: %s", CleanPath(rel), why),
				Hint: "Add private files to .gitignore or remove them before starting the session.",
				Code: "copy_sensitive",
				Kind: KindRefused,
			}
		}
		fi, serr := repoRoot.Lstat(rel)
		if serr != nil {
			continue
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			skipped = append(skipped, rel+" (symbolic link)")
			continue
		}
		if !fi.Mode().IsRegular() {
			skipped = append(skipped, rel+" (special file)")
			continue
		}
		if len(files)+1 > DefaultCPMaxEntries {
			return nil, nil, 0, &UserError{
				Msg:  fmt.Sprintf("untracked files exceed the %d-file limit", DefaultCPMaxEntries),
				Hint: "Commit or ignore build artefacts before starting the session.",
				Code: "cp_too_big",
				Kind: KindRefused,
			}
		}
		totalBytes += fi.Size()
		if patchSize+totalBytes > cpMax {
			return nil, nil, 0, mirrorDirtyTooBigError(patchSize+totalBytes, cpMax)
		}
		files = append(files, rel)
	}
	return files, skipped, totalBytes, nil
}

func mirrorDirtyTooBigError(size, maxBytes int64) error {
	return &UserError{
		Msg:  fmt.Sprintf("uncommitted and untracked changes hold %s, above sandbox.cp_max (%s)", formatCopySize(size), formatCopySize(maxBytes)),
		Hint: "Commit or ignore large files, or raise [sandbox] cp_max in config.toml.",
		Code: "cp_too_big",
		Kind: KindRefused,
	}
}
