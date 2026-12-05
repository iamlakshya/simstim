package client

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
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
	LeftOnLaptop   []string
}

// PreparedMirror holds all laptop inputs prepared to mirror localDir into a
// sandbox session (decision 0061). Call Cleanup when finished.
type PreparedMirror struct {
	dir            string
	homeDir        string
	explicitHome   bool
	Mode           MirrorMode
	MirrorPrivate  string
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
	LeftOnLaptop   []string
	CopyItems      []CopyInItem
	CopyInMax      int64
	HomeFiles      []api.HomeFile
	HomeCleanDirs  []string
	GitUserName    string
	GitUserEmail   string
	SandboxFile    *api.RepoSandboxFile
	SetupScripts   *api.RepoSetupScripts
	Conversations  *PreparedConversation
}

// MirrorOptions controls optional local inputs carried into a mirrored session.
type MirrorOptions struct {
	Continue bool
	Secrets  map[string]string
}

// Cleanup removes temporary bundle, patch and conversation snapshot files
// created by PrepareMirrorFolder.
func (p *PreparedMirror) Cleanup() {
	if p == nil {
		return
	}
	p.Conversations.Cleanup()
	if p.dir != "" {
		_ = os.RemoveAll(p.dir)
	}
}

// PrepareMirrorFolder prepares a laptop folder for mirroring into a session on
// h: a git repository as a bundle plus uncommitted patch and untracked files,
// or any other folder by copy within cp_max, alongside the agent's non-secret
// laptop settings and git identity (decision 0061).
func PrepareMirrorFolder(ctx context.Context, localDir, agentKind string, settings Settings, h Host, progress SeedProgressFunc) (*PreparedMirror, error) {
	return PrepareMirrorFolderWithOptions(ctx, localDir, agentKind, settings, h, MirrorOptions{}, progress)
}

// PrepareMirrorFolderWithOptions is PrepareMirrorFolder with optional
// MirrorOptions, such as carrying the project's local conversation for
// `run --continue` (decision 0067).
func PrepareMirrorFolderWithOptions(ctx context.Context, localDir, agentKind string, settings Settings, h Host, opts MirrorOptions, progress SeedProgressFunc) (*PreparedMirror, error) {
	if strings.TrimSpace(localDir) == "" {
		localDir = "."
	}
	homeDir, explicitHome := homeDirFromContext(ctx)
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
	if why := checkSensitiveLocalPathInHome(absDir, homeDir, explicitHome); why != "" {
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
	mirrorPrivate, err := ResolveMirrorPrivate(settings, h)
	if err != nil {
		return nil, err
	}
	homeFiles, cleanDirs, err := collectAgentSettingsForHome(homeDir, agentKind, explicitHome)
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
		homeDir:       homeDir,
		explicitHome:  explicitHome,
		MirrorPrivate: mirrorPrivate,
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

	top, hasHead, err := detectMirrorGitRepo(ctx, absDir)
	if err != nil {
		return nil, err
	}
	if hasHead {
		if err := populateMirrorGit(ctx, pm, homeDir, absDir, top, sizes, mirrorPrivate, progress); err != nil {
			return nil, err
		}
	} else {
		if err := populateMirrorCopy(ctx, pm, homeDir, explicitHome, absDir, sizes, mirrorPrivate); err != nil {
			return nil, err
		}
	}
	pm.LeftOnLaptop = api.CleanLeftOnLaptop(pm.LeftOnLaptop)
	if len(pm.LeftOnLaptop) > 0 {
		emitSeedProgress(progress, SeedProgress{
			Kind:  SeedProgressLeftOnLaptop,
			Files: slices.Clone(pm.LeftOnLaptop),
		})
	}
	if opts.Continue {
		conv, cerr := collectProjectConversationsForHome(ctx, homeDir, explicitHome, absDir, pm.GuestCwd, agentKind, sizes.CPMax, opts.Secrets, true)
		if cerr != nil {
			return nil, cerr
		}
		pm.Conversations = conv
	}
	ok = true
	return pm, nil
}

// ResolveMirrorPrivate resolves [sandbox] mirror_private from config.toml and
// hosts.toml (host overrides global, empty defaults to "skip").
func ResolveMirrorPrivate(s Settings, h Host) (string, error) {
	raw := s.Sandbox.MirrorPrivate
	if h.Sandbox != nil && strings.TrimSpace(h.Sandbox.MirrorPrivate) != "" {
		raw = h.Sandbox.MirrorPrivate
	}
	mode, err := api.ParseMirrorPrivate(raw)
	if err != nil {
		msg, hint := err.Error(), `Set [sandbox] mirror_private = "skip" or "refuse" in config.toml.`
		if before, after, ok := strings.Cut(msg, ". Try: "); ok {
			msg, hint = before, after
		}
		return "", &UserError{Msg: msg, Hint: hint, Code: "bad_config", Kind: KindUsage}
	}
	return mode, nil
}

// checkMirrorEntrySensitiveInHome returns why fullLocal is a private file or
// folder to leave behind/refuse during mirroring, or "" when allowed. It checks
// every path segment of name (the workspace-relative path) so nested private
// directories such as credentials/token.json are caught in both Git and copy
// modes. A broken non-private symlink returns "" so callers skip it as a normal
// symlink rather than reporting it as a private file.
func checkMirrorEntrySensitiveInHome(fullLocal, name string, fi fs.FileInfo, homeDir string, explicitHome bool) string {
	if why := privateRelPath(name); why != "" {
		return why
	}
	if fi != nil && fi.Mode()&fs.ModeSymlink != 0 {
		if _, err := filepath.EvalSymlinks(fullLocal); err != nil {
			return ""
		}
	}
	return checkSensitiveLocalPathInHome(fullLocal, homeDir, explicitHome)
}

func populateMirrorGit(ctx context.Context, pm *PreparedMirror, homeDir, absDir, top string, sizes SandboxSizes, mirrorPrivate string, progress SeedProgressFunc) error {
	wsLocal, relSub := logicalWorkspaceRoot(top, absDir)
	guestHome, wsGuest, guestCwd, err := resolveMirrorGuestPaths(homeDir, wsLocal, relSub)
	if err != nil {
		return err
	}
	sf, err := readLaptopSandboxFile(wsLocal, top)
	if err != nil {
		return err
	}
	seed, err := prepareMirrorGitSeed(ctx, top, pm.dir, sizes.SeedMax, sizes.CPMax, pm.GitUserName, pm.GitUserEmail, mirrorPrivate, progress)
	if err != nil {
		return err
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
	pm.LeftOnLaptop = seed.LeftOnLaptop
	pm.SandboxFile = sf
	pm.SetupScripts = sandbox.InspectSetupScriptsContext(ctx, wsLocal, top)
	if seed.UserName != "" {
		pm.GitUserName = seed.UserName
	}
	if seed.UserEmail != "" {
		pm.GitUserEmail = seed.UserEmail
	}
	return nil
}

func populateMirrorCopy(ctx context.Context, pm *PreparedMirror, homeDir string, explicitHome bool, absDir string, sizes SandboxSizes, mirrorPrivate string) error {
	guestHome, wsGuest, guestCwd, err := resolveMirrorGuestPaths(homeDir, absDir, "")
	if err != nil {
		return err
	}
	sf, err := readLaptopSandboxFile(absDir, absDir)
	if err != nil {
		return err
	}
	totalBytes, skipped, leftBehind, err := validateMirrorCopyDirForHome(absDir, homeDir, explicitHome, sizes.CPMax, DefaultCPMaxEntries, mirrorPrivate)
	if err != nil {
		return err
	}
	pm.Mode = MirrorModeCopy
	pm.GuestHome = guestHome
	pm.WorkspaceGuest = wsGuest
	pm.GuestCwd = guestCwd
	pm.DefaultName = filepath.Base(absDir)
	pm.CopyDir = absDir
	pm.CopyBytes = totalBytes
	pm.CopySkipped = skipped
	pm.LeftOnLaptop = leftBehind
	pm.SandboxFile = sf
	pm.SetupScripts = sandbox.InspectSetupScriptsContext(ctx, absDir, absDir)
	return nil
}

func detectMirrorGitRepo(ctx context.Context, absDir string) (top string, hasHead bool, err error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	if _, err := exec.LookPath("git"); err != nil {
		return "", false, &UserError{
			Msg:  "git is not installed on this laptop",
			Hint: "Install git, then run the command again.",
			Code: "no_git",
		}
	}
	out, err := seedGitOut(ctx, absDir, []string{"LC_ALL=C"}, "rev-parse", "--show-toplevel")
	if err != nil {
		if ctx.Err() != nil {
			return "", false, ctx.Err()
		}
		if isConfirmedNotGitRepo(absDir, err) {
			return "", false, nil
		}
		return "", false, mirrorGitInspectErr(absDir, err)
	}
	top = strings.TrimSpace(out)
	if top == "" {
		return "", false, mirrorGitInspectErr(absDir, errors.New("git returned an empty repository root"))
	}
	if _, err := seedGitOut(ctx, top, []string{"LC_ALL=C"}, "rev-parse", "--verify", "HEAD^{commit}"); err != nil {
		if ctx.Err() != nil {
			return "", false, ctx.Err()
		}
		unborn, uerr := isUnbornGitHead(ctx, top)
		if uerr != nil {
			if ctx.Err() != nil {
				return "", false, ctx.Err()
			}
			return "", false, mirrorGitInspectErr(top, uerr)
		}
		if unborn {
			return "", false, nil
		}
		return "", false, mirrorGitInspectErr(top, err)
	}
	return top, true, nil
}

func isConfirmedNotGitRepo(absDir string, err error) bool {
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "not a git repository") {
		return false
	}
	return !hasAncestorGitEntry(absDir)
}

func hasAncestorGitEntry(absDir string) bool {
	cur := filepath.Clean(absDir)
	for {
		if _, err := os.Lstat(filepath.Join(cur, ".git")); err == nil || !errors.Is(err, fs.ErrNotExist) {
			return true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return false
		}
		cur = parent
	}
}

func isUnbornGitHead(ctx context.Context, top string) (bool, error) {
	refOut, err := seedGitOut(ctx, top, []string{"LC_ALL=C"}, "symbolic-ref", "--quiet", "HEAD")
	if err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return false, nil
	}
	ref := strings.TrimSpace(refOut)
	if !strings.HasPrefix(ref, "refs/heads/") {
		return false, nil
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := seedGitCmd(cctx, top, []string{"LC_ALL=C"}, "show-ref", "--verify", "--quiet", ref)
	_, stderr, _, rerr := runBoundedCmdOutput(cctx, cancel, cmd, maxSeedGitStdout)
	if rerr == nil {
		// The branch ref exists, so HEAD^{commit} failing means a corrupt commit/ref.
		return false, nil
	}
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	var exitErr *exec.ExitError
	if errors.As(rerr, &exitErr) && exitErr.ExitCode() == 1 && strings.TrimSpace(stderr) == "" {
		return true, nil
	}
	if msg := strings.TrimSpace(stderr); msg != "" {
		return false, errors.New(msg)
	}
	return false, rerr
}

func mirrorGitInspectErr(dir string, err error) error {
	return &UserError{
		Msg:  fmt.Sprintf("could not inspect git repository in %s: %v", CleanPath(dir), CleanLine(err.Error())),
		Hint: "Check the repository with git status and try again.",
		Code: "seed_failed",
	}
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
	if err != nil || rel == "." || rel == "" || isRelativeOutside(rel) {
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
		// /home/agent and /work/<base> inside the Linux sandbox, while still
		// refusing HOME itself or any ancestor containing HOME.
		if err := checkNonPOSIXWorkspaceNotHome(homeDir, wsLocal); err != nil {
			return "", "", "", err
		}
		guestHome = api.DefaultGuestHome
		wsGuest = path.Join("/work", nonPOSIXPathBase(wsLocal))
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
