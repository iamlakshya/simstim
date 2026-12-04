package host

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/pkg/sftp"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall/process"
)

type seedCloneArgs struct {
	BundlePath string `json:"bundle_path"`
	PatchPath  string `json:"patch_path,omitempty"`
	DestDir    string `json:"dest_dir"`
	Branch     string `json:"branch"`
	Detached   bool   `json:"detached,omitempty"`
	Origin     string `json:"origin,omitempty"`
	UserName   string `json:"user_name,omitempty"`
	UserEmail  string `json:"user_email,omitempty"`
}

type seedCloneResult struct {
	Head string `json:"head"`
}

// seedClone runs inside git-op (with gitSafe: hooks and fsmonitor off, version
// gate, systemd scope and timeout) to clone one uploaded laptop git bundle into
// DestDir, optionally apply an uncommitted patch, restore its origin URL, and
// configure user.name / user.email (spec 17.4, decision 0061).
func seedClone(ctx context.Context, a *seedCloneArgs) (*seedCloneResult, error) {
	if a == nil || a.BundlePath == "" || a.DestDir == "" || (!a.Detached && a.Branch == "") {
		return nil, UserError("bad_request", "seed.clone needs bundle_path, dest_dir and branch", "Update the client.")
	}
	if _, err := exec.LookPath("git"); err != nil {
		return nil, UserError("no_git", "git is not installed on this host", "Install git on the host.")
	}
	if err := gitVersionGate(ctx); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(a.DestDir), 0o700); err != nil {
		return nil, fmt.Errorf("create seed parent: %w", err)
	}
	if err := cloneSeedBundle(ctx, a); err != nil {
		return nil, err
	}
	if err := configureSeedRepo(ctx, a); err != nil {
		return nil, err
	}
	head, err := gitRun(ctx, a.DestDir, "rev-parse", "HEAD")
	if err != nil {
		return nil, asUserError(err, "seed_failed", "Check the seeded repository.")
	}
	return &seedCloneResult{Head: strings.TrimSpace(head)}, nil
}

func cloneSeedBundle(ctx context.Context, a *seedCloneArgs) error {
	if a.Detached {
		if _, err := gitRun(ctx, filepath.Dir(a.DestDir), "init", "--quiet", "--", a.DestDir); err != nil {
			return asUserError(err, "seed_failed", "Check that git can create folders on this host.")
		}
		if _, err := gitRun(ctx, a.DestDir, "fetch", "--quiet", "--", a.BundlePath, "HEAD"); err != nil {
			return asUserError(err, "seed_failed", "Check that the local repository has commits at HEAD.")
		}
		if _, err := gitRun(ctx, a.DestDir, "checkout", "--quiet", "--detach", "FETCH_HEAD"); err != nil {
			return asUserError(err, "seed_failed", "Check the seeded repository.")
		}
		if a.Origin != "" {
			if _, err := gitRun(ctx, a.DestDir, "remote", "add", "--", "origin", a.Origin); err != nil {
				return asUserError(err, "seed_failed", "Check the origin remote URL of the local repository.")
			}
		}
		return nil
	}
	if _, err := gitRun(ctx, filepath.Dir(a.DestDir), "clone", "--branch="+a.Branch, "--", a.BundlePath, a.DestDir); err != nil {
		return asUserError(err, "seed_failed", "Check that the local repository has commits on its current branch.")
	}
	if a.Origin != "" {
		if _, err := gitRun(ctx, a.DestDir, "remote", "set-url", "--", "origin", a.Origin); err != nil {
			return asUserError(err, "seed_failed", "Check the origin remote URL of the local repository.")
		}
	} else {
		_, _ = gitRun(ctx, a.DestDir, "remote", "remove", "origin")
	}
	return nil
}

func configureSeedRepo(ctx context.Context, a *seedCloneArgs) error {
	if a.UserName != "" {
		if _, err := gitRun(ctx, a.DestDir, "config", "--", "user.name", a.UserName); err != nil {
			return asUserError(err, "seed_failed", "Check git user.name on your laptop.")
		}
	}
	if a.UserEmail != "" {
		if _, err := gitRun(ctx, a.DestDir, "config", "--", "user.email", a.UserEmail); err != nil {
			return asUserError(err, "seed_failed", "Check git user.email on your laptop.")
		}
	}
	if a.PatchPath != "" {
		st, err := os.Stat(a.PatchPath)
		if err != nil {
			return asUserError(err, "seed_failed", "Check the uncommitted changes in your local repository and try again.")
		}
		if st.Size() > 0 {
			if _, err := gitRun(ctx, a.DestDir, "apply", "--whitespace=nowarn", "--", a.PatchPath); err != nil {
				return asUserError(err, "seed_failed", "Check the uncommitted changes in your local repository and try again.")
			}
		}
	}
	return nil
}

// RunStageSFTP serves SFTP over in and out starting in the session's private
// staging folder so the client can upload copy-in files and seed bundles over
// P1.6's pkg/sftp path (spec 17.3, 17.4).
func RunStageSFTP(id string, in io.Reader, out io.Writer) error {
	if err := CheckCaller(); err != nil {
		return err
	}
	if !validID(id) {
		return UserError("not_found", "no session "+id, "List sessions to find its ID.")
	}
	if _, err := LoadManifest(id); err != nil {
		return UserError("not_found", "no session "+id, "List sessions to find its ID.")
	}
	stageDir := paths.StageDir(id)
	if err := paths.EnsurePrivateDir(stageDir); err != nil {
		return fmt.Errorf("create staging folder: %w", err)
	}
	srv, err := sftp.NewServer(stdioRWC{Reader: in, Writer: out}, sftp.WithServerWorkingDirectory(stageDir))
	if err != nil {
		return fmt.Errorf("start stage SFTP server: %w", err)
	}
	defer srv.Close()
	if err := srv.Serve(); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("serve stage SFTP: %w", err)
	}
	return nil
}

// startDeferredSession launches a deferred session after its manifest and
// staged inputs are applied; StartDeferred already holds op.lock. Tests may
// override it to inspect the final manifest.
var startDeferredSession = startSessionLocked

// StartDeferred applies staged seed bundles and copy-in files for a session
// created with DeferStart=true, cleans up the staging folder, and launches the
// session's holder or supervisor (spec 17.3, 17.4).
func StartDeferred(a api.SessionStartArgs) (*SessionInfo, error) {
	if err := CheckCaller(); err != nil {
		return nil, err
	}
	if err := checkDrain(false); err != nil {
		return nil, err
	}
	if !validID(a.ID) {
		return nil, UserError("not_found", "no session "+a.ID, "List sessions to find its ID.")
	}
	unlock, err := lockSession(a.ID)
	if err != nil {
		return nil, err
	}
	defer unlock()

	m, err := LoadManifest(a.ID)
	if err != nil {
		return nil, UserError("not_found", "no session "+a.ID, "List sessions to find its ID.")
	}
	if m.SandboxOf != "" {
		return nil, UserError("bad_request",
			"session "+m.Name+" runs inside another session's sandbox and cannot use deferred start",
			"Start sessions in an existing sandbox with new --in without --copy or --seed.")
	}
	if alive(a.ID) {
		return nil, UserError("agent_running", "session "+m.Name+" is already running", "Attach to the running session.")
	}
	if !isPendingDeferredSession(m) {
		return nil, UserError("bad_request",
			"session "+m.Name+" has already started and cannot use deferred start",
			"Use resume to restart a stopped session.")
	}
	secretNames, err := checkSecrets(a.Secrets)
	if err != nil {
		return nil, err
	}
	if err := applyDeferredSecrets(m, secretNames, a); err != nil {
		return nil, err
	}
	stageDir := paths.StageDir(a.ID)
	defer func() { _ = removeSessionDir(stageDir) }()

	if err := applyDeferredWorkspace(m, stageDir, a); err != nil {
		return nil, err
	}
	if err := applyMirrorSettingsUpdate(m, a.HomeFiles, a.HomeCleanDirs, a.GitUserName, a.GitUserEmail, false); err != nil {
		return nil, err
	}
	if left := api.CleanLeftOnLaptop(a.LeftOnLaptop); len(left) > 0 {
		m.LeftOnLaptop = left
	}
	m.Secrets = secretNames
	m.CopiesPending = false
	m.Status = Status{State: StateStarting, Since: time.Now().UTC(), Source: "host"}
	return startDeferredSession(m, a.Secrets)
}

func isPendingDeferredSession(m *Manifest) bool {
	if m == nil {
		return false
	}
	if m.Run.HolderPID != 0 || m.Run.AgentPID != 0 {
		return false
	}
	if m.CopiesPending {
		return true
	}
	if !m.Run.StartedAt.IsZero() {
		return false
	}
	switch m.Status.State {
	case "", StateStarting:
		return m.Status.Source == ""
	case StateStopped:
		return m.Status.Source == "" && m.Status.Reason == "waiting for laptop files"
	default:
		return false
	}
}

func cloneOneStagedSeed(stageRoot *os.Root, stageDir string, s api.SeedRepoSpec, destDir string) (string, error) {
	rel, err := cleanStageRel(s.BundleRel)
	if err != nil {
		return "", err
	}
	st, err := stageRoot.Lstat(rel)
	if err != nil || !st.Mode().IsRegular() {
		return "", UserError("seed_failed", fmt.Sprintf("staged bundle %s is missing", s.Name), "Run the command again.")
	}
	bundlePath := filepath.Join(stageDir, filepath.FromSlash(rel))
	var patchPath string
	if s.PatchRel != "" {
		prel, err := cleanStageRel(s.PatchRel)
		if err != nil {
			return "", err
		}
		pst, err := stageRoot.Lstat(prel)
		if err != nil || !pst.Mode().IsRegular() {
			return "", UserError("seed_failed", fmt.Sprintf("staged patch for %s is missing", s.Name), "Run the command again.")
		}
		patchPath = filepath.Join(stageDir, filepath.FromSlash(prel))
	}
	ans, err := gitOp(gitOpSeedClone, gitOpRequest{
		Seed: &seedCloneArgs{
			BundlePath: bundlePath,
			PatchPath:  patchPath,
			DestDir:    destDir,
			Branch:     s.Branch,
			Detached:   s.Detached,
			Origin:     s.Origin,
			UserName:   s.UserName,
			UserEmail:  s.UserEmail,
		},
	})
	if err != nil {
		return "", err
	}
	if s.UntrackedRel != "" {
		if err := copyStagedUntrackedToRepo(stageRoot, s.UntrackedRel, destDir); err != nil {
			return "", err
		}
	}
	head := ""
	if ans.Seed != nil {
		head = ans.Seed.Head
	}
	return head, nil
}

func applyStagedSeeds(m *Manifest, stageDir string, seeds []api.SeedRepoSpec) error {
	if isSandboxedWall(m) && !sandboxHostHasGit() {
		return stageSandboxedReposForGuest(m, stageDir, seeds)
	}
	workBase := paths.WorkDir(m.ID)
	if err := paths.EnsurePrivateDir(workBase); err != nil {
		return err
	}
	stageRoot, err := os.OpenRoot(stageDir)
	if err != nil {
		return UserError("seed_failed", "staged seed bundles are missing", "Run the command again.")
	}
	defer stageRoot.Close()

	seenNames := map[string]bool{}
	var records []api.SeedRepoRecord
	for _, s := range seeds {
		if err := validateRepoBaseName(s.Name); err != nil {
			return err
		}
		if seenNames[s.Name] {
			return UserError("seed_conflict", fmt.Sprintf("two seeded repositories share the name %q", s.Name),
				"Seed repositories with distinct folder names.")
		}
		seenNames[s.Name] = true
		destDir := filepath.Join(workBase, s.Name)
		head, err := cloneOneStagedSeed(stageRoot, stageDir, s, destDir)
		if err != nil {
			return err
		}
		records = append(records, api.SeedRepoRecord{
			Name:     s.Name,
			Dir:      destDir,
			Branch:   s.Branch,
			SeedHead: head,
		})
	}
	m.SeedRepos = records
	attachSeedWorkspaces(m, workBase, records)
	if len(records) == 1 && isMirroredWorkspace(m) {
		if err := ensureGuestCwdSubdir(records[0].Dir, m); err != nil {
			return err
		}
	}
	recordSeedHeads(m, records)
	return nil
}

func recordSeedHeads(m *Manifest, records []api.SeedRepoRecord) {
	for _, r := range records {
		if r.SeedHead == "" {
			continue
		}
		if m.SeedHeads == nil {
			m.SeedHeads = map[string]string{}
		}
		m.SeedHeads[hostToGuestPath(m, r.Dir)] = r.SeedHead
	}
}

func hostToGuestPath(m *Manifest, hostDir string) string {
	if !isWalled(m) {
		return hostDir
	}
	if m.Wall.WorkspaceHost == hostDir && m.Wall.WorkspaceGuest != "" {
		return m.Wall.WorkspaceGuest
	}
	for _, wm := range m.Wall.ExtraRW {
		if wm.Source == hostDir && wm.Dest != "" {
			return wm.Dest
		}
	}
	for _, wm := range m.Wall.ExtraRO {
		if wm.Source == hostDir && wm.Dest != "" {
			return wm.Dest
		}
	}
	return hostDir
}

// ResolvePullGuestRepo resolves the guest workspace path and trusted seed head
// OID for walled bundle pulls, honouring --repo on multi-repo sessions
// (isolation spec 6.10, 17.4).
func ResolvePullGuestRepo(m *Manifest, wantRepo string) (guestDir, seedHead string, err error) {
	hostDir, err := resolvePullRepoDir(m, wantRepo)
	if err != nil {
		return "", "", err
	}
	guestDir = hostToGuestPath(m, hostDir)
	for _, r := range m.SeedRepos {
		if r.Dir == hostDir && r.SeedHead != "" {
			return guestDir, r.SeedHead, nil
		}
	}
	if m != nil && len(m.SeedHeads) > 0 {
		if sha := m.SeedHeads[guestDir]; sha != "" {
			return guestDir, sha, nil
		}
		if sha := m.SeedHeads[m.Cwd]; sha != "" {
			return guestDir, sha, nil
		}
	}
	return guestDir, "", nil
}

// attachSeedWorkspaces updates the session's workspace (and sandboxed-wall
// bind mounts) after cloning one or more laptop seed repositories (spec 17.4).
func attachSeedWorkspaces(m *Manifest, workBase string, records []api.SeedRepoRecord) {
	if len(records) == 0 {
		return
	}
	if isSandboxedWall(m) {
		defer rebindSeededSetupHooks(m)
		if m.Wall.WorkspaceHost == workBase {
			m.Wall.WorkspaceHost = records[0].Dir
			if !isMirroredWorkspace(m) {
				m.Wall.WorkspaceGuest = process.WorkspaceGuestPath(records[0].Dir)
				m.Cwd = m.Wall.WorkspaceGuest
			}
			for _, r := range records[1:] {
				addProcessCopyMount(m, r.Dir, process.WorkspaceGuestPath(r.Dir))
			}
			return
		}
		for _, r := range records {
			dest := process.WorkspaceGuestPath(r.Dir)
			if dest == m.Wall.WorkspaceGuest {
				dest = "/work/seed-" + r.Name
			}
			addProcessCopyMount(m, r.Dir, dest)
		}
		return
	}
	if m.Cwd == workBase && len(records) == 1 {
		m.Cwd = records[0].Dir
	}
}

func cleanStageRel(rel string) (string, error) {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.ContainsRune(rel, '\\') || strings.ContainsRune(rel, 0) {
		return "", UserError("cp_path", "invalid staging path", "Update the client.")
	}
	c := path.Clean(rel)
	if c == "." || c == ".." || strings.HasPrefix(c, "../") {
		return "", UserError("cp_path", "invalid staging path", "Update the client.")
	}
	return c, nil
}

func validateRepoBaseName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\:`+"\x00") || strings.ContainsFunc(name, unicode.IsControl) {
		return UserError("bad_request", fmt.Sprintf("invalid repository name %q", api.CleanText(name, 64)),
			"Seed repositories with plain folder names.")
	}
	return nil
}

// resolvePullRepoDir selects the repository directory on the host for
// RunPullBundle, honouring --repo when a session holds multiple repositories
// (spec 17.4).
func resolvePullRepoDir(m *Manifest, wantRepo string) (string, error) {
	hostCwd := m.HostDir()
	if len(m.SeedRepos) == 0 {
		if wantRepo != "" && filepath.Base(hostCwd) != wantRepo {
			return "", UserError("repo_not_found", fmt.Sprintf("session %s has no repository named %q", m.Name, api.CleanText(wantRepo, 64)),
				"Run pull without --repo, or check the session's folder.")
		}
		return hostCwd, nil
	}
	byName := make(map[string]string, len(m.SeedRepos)+1)
	var names []string
	for _, r := range m.SeedRepos {
		if r.Name != "" && r.Dir != "" {
			byName[r.Name] = r.Dir
			names = append(names, r.Name)
		}
	}
	// If the session also started in a separate host --dir that is a git repo,
	// include it alongside the seeded repositories (spec 17.4).
	if !isMicroVM(m) && hostCwd != "" && hostCwd != paths.WorkDir(m.ID) {
		already := false
		for _, r := range m.SeedRepos {
			if r.Dir == hostCwd {
				already = true
				break
			}
		}
		if !already {
			if _, err := os.Stat(filepath.Join(hostCwd, ".git")); err == nil {
				base := filepath.Base(hostCwd)
				if _, exists := byName[base]; !exists {
					byName[base] = hostCwd
					names = append(names, base)
				}
			}
		}
	}
	sort.Strings(names)
	if wantRepo != "" {
		if dir, ok := byName[wantRepo]; ok {
			return dir, nil
		}
		return "", UserError("repo_not_found", fmt.Sprintf("session %s has no repository named %q", m.Name, api.CleanText(wantRepo, 64)),
			"Pass --repo with one of: "+strings.Join(names, ", ")+".")
	}
	if len(names) == 1 {
		return byName[names[0]], nil
	}
	return "", UserError("repo_ambiguous", fmt.Sprintf("session %s has %d repositories: %s", m.Name, len(names), strings.Join(names, ", ")),
		"Pass --repo with one of: "+strings.Join(names, ", ")+".")
}
