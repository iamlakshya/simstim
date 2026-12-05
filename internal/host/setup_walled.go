package host

import (
	"fmt"
	"path"
	"path/filepath"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

// walledSetupHooks holds the guest-side repository setup and resume scripts
// approved for a sandboxed or microvm session (decision 0067). Host hooks
// under ~/.config/<name>/hooks are never run inside a wall.
type walledSetupHooks struct {
	setupGuest  string
	resumeGuest string
	setupRel    string
	resumeRel   string
	rootGuest   string
	seedName    string
	hash        string
	setupSHA    string
	resumeSHA   string
}

func (h walledSetupHooks) any() bool { return h.setupGuest != "" || h.resumeGuest != "" }

func applyWalledSetupHooks(m *Manifest, h walledSetupHooks) {
	if m == nil || !h.any() {
		return
	}
	m.SetupHook = h.setupGuest
	m.ResumeHook = h.resumeGuest
	m.RunHook = h.setupGuest
	m.SetupHash = h.hash
	if m.Wall != nil {
		m.Wall.SetupRootGuest = h.rootGuest
		m.Wall.SetupScriptSHA256 = h.setupSHA
		m.Wall.ResumeScriptSHA256 = h.resumeSHA
		m.Wall.SetupSeedName = h.seedName
		m.Wall.SetupHookRel = h.setupRel
		m.Wall.ResumeHookRel = h.resumeRel
	}
}

// resolveSandboxedSetupHooks resolves repository setup scripts for a process
// or gvisor walled session from either the mounted host workspace or laptop
// seed/mirror metadata in a.RepoSetup. On error or trust prompt, any newly
// created worktree gi is discarded first.
func resolveSandboxedSetupHooks(a NewArgs, wsHost, wsGuest string, isScratch bool, gi *GitInfo) (walledSetupHooks, error) {
	if a.SeedWorkspace || isScratch {
		if a.RepoSetup == nil {
			return walledSetupHooks{}, nil
		}
		h, err := resolveProvidedWalledSetupHooks(a, wsGuest)
		if err != nil {
			return walledSetupHooks{}, discardWorktreeOnErr(err, gi)
		}
		return h, nil
	}
	h, decided, err := resolveHostWalledSetupHooks(a, wsHost, wsGuest)
	if err != nil {
		return walledSetupHooks{}, discardWorktreeOnErr(err, gi)
	}
	if decided || h.any() || a.RepoSetup == nil {
		return h, nil
	}
	h, err = resolveProvidedWalledSetupHooks(a, wsGuest)
	if err != nil {
		return walledSetupHooks{}, discardWorktreeOnErr(err, gi)
	}
	return h, nil
}

func resolveHostWalledSetupHooks(a NewArgs, wsHost, wsGuest string) (walledSetupHooks, bool, error) {
	repo, top, err := repoOf(wsHost)
	if err != nil {
		return walledSetupHooks{}, false, err
	}
	run, known := a.SetupTrust[repo]
	if a.Setup == api.SetupSkip || (a.Setup != api.SetupRun && known && !run) {
		return walledSetupHooks{}, true, nil
	}
	s, err := readScripts(top)
	if err != nil {
		return walledSetupHooks{}, false, scriptUserError(repo, err)
	}
	setupRel, hasSetup := relInsideDir(wsHost, s.setup)
	resumeRel, hasResume := relInsideDir(wsHost, s.resume)
	if !hasSetup && !hasResume {
		return walledSetupHooks{}, false, nil
	}
	if a.Setup != api.SetupRun && a.SetupHashes[repo] != s.hash {
		script := s.setup
		if !hasSetup {
			script = s.resume
		}
		return walledSetupHooks{}, false, setupQuestionWalled(repo, script, s.hash, a.SetupHashes[repo] != "")
	}
	effResumeRel, effResumeSHA := resumeRel, s.resumeSHA
	if !hasResume && hasSetup {
		// Walled sessions re-run an idempotent .<name>/setup on resume when no
		// separate .<name>/resume script is defined (decision 0067).
		effResumeRel, effResumeSHA = setupRel, s.setupSHA
	}
	return walledSetupHooks{
		setupGuest:  joinGuestRel(wsGuest, setupRel),
		resumeGuest: joinGuestRel(wsGuest, effResumeRel),
		setupRel:    setupRel,
		resumeRel:   effResumeRel,
		rootGuest:   wsGuest,
		hash:        s.hash,
		setupSHA:    s.setupSHA,
		resumeSHA:   effResumeSHA,
	}, true, nil
}

// resolveProvidedWalledSetupHooks checks trust and builds guest paths for
// laptop-read setup scripts carried in a.RepoSetup (seeded or mirrored starts
// across process, gvisor and microvm walls).
func resolveProvidedWalledSetupHooks(a NewArgs, wsGuest string) (walledSetupHooks, error) {
	rs := a.RepoSetup
	if rs == nil {
		return walledSetupHooks{}, nil
	}
	repo := rs.Repo
	run, known := a.SetupTrust[repo]
	if a.Setup == api.SetupSkip || (a.Setup != api.SetupRun && known && !run) {
		return walledSetupHooks{}, nil
	}
	if rs.ErrorCode != "" {
		return walledSetupHooks{}, providedScriptError(rs)
	}
	if !rs.HasSetup && !rs.HasResume {
		return walledSetupHooks{}, nil
	}
	if a.Setup != api.SetupRun && (rs.Hash == "" || a.SetupHashes[repo] != rs.Hash) {
		rel := sandbox.SetupScriptRel("setup")
		if !rs.HasSetup {
			rel = sandbox.SetupScriptRel("resume")
		}
		script := filepath.Join(repo, filepath.FromSlash(rel))
		return walledSetupHooks{}, setupQuestionWalled(repo, script, rs.Hash, a.SetupHashes[repo] != "")
	}
	var setupRel, resumeRel, resumeSHA string
	if rs.HasSetup {
		setupRel = sandbox.SetupScriptRel("setup")
	}
	if rs.HasResume {
		resumeRel = sandbox.SetupScriptRel("resume")
		resumeSHA = rs.ResumeSHA256
	} else if rs.HasSetup {
		resumeRel = setupRel
		resumeSHA = rs.SetupSHA256
	}
	rootGuest := wsGuest
	if rs.SeedName != "" && rootGuest != "" {
		rootGuest = path.Join(rootGuest, rs.SeedName)
	}
	return walledSetupHooks{
		setupGuest:  joinGuestRel(rootGuest, setupRel),
		resumeGuest: joinGuestRel(rootGuest, resumeRel),
		setupRel:    setupRel,
		resumeRel:   resumeRel,
		rootGuest:   rootGuest,
		seedName:    rs.SeedName,
		hash:        rs.Hash,
		setupSHA:    rs.SetupSHA256,
		resumeSHA:   resumeSHA,
	}, nil
}

func providedScriptError(rs *api.RepoSetupScripts) error {
	script := rs.ErrorScript
	if script == "" {
		script = sandbox.SetupScriptRel("setup")
	}
	msg := rs.ErrorMessage
	if rs.ErrorCode == api.CodeSetupOutside {
		if msg == "" {
			msg = fmt.Sprintf("the setup script of %s, %s, points outside the repository, so it cannot run", rs.Repo, script)
		}
		return UserError(api.CodeSetupOutside, msg, fmt.Sprintf("Make %s a file in the repository, or start with --no-setup-script.", script))
	}
	if msg == "" {
		msg = fmt.Sprintf("could not read the setup script of %s, %s", rs.Repo, script)
	}
	return UserError(api.CodeSetupUnreadable, msg, fmt.Sprintf("Make %s readable, or start with --no-setup-script.", script))
}

func setupQuestionWalled(repo, script, hash string, changed bool) error {
	msg := fmt.Sprintf("%s has a setup script, %s, and you have not said whether it may run on this host", repo, script)
	if changed {
		msg = fmt.Sprintf("the setup script of %s changed after you trusted it", repo)
	}
	return questionError(api.CodeSetupTrust, msg, "Pass --setup-script to run it, or --no-setup-script to start without it. The launcher asks.",
		api.SetupQuestion{Repo: repo, Script: script, Hash: hash, Walled: true})
}

// rebindSeededSetupHooks updates guest setup/resume hook paths once seeded
// repository workspaces settle on their final guest directories.
func rebindSeededSetupHooks(m *Manifest) {
	if m == nil || m.Wall == nil || (m.Wall.SetupHookRel == "" && m.Wall.ResumeHookRel == "") {
		return
	}
	rootGuest := m.Wall.WorkspaceGuest
	if m.Wall.SetupSeedName != "" {
		for _, r := range m.SeedRepos {
			if r.Name == m.Wall.SetupSeedName {
				rootGuest = hostToGuestPath(m, r.Dir)
				break
			}
		}
	} else if len(m.SeedRepos) == 1 {
		rootGuest = hostToGuestPath(m, m.SeedRepos[0].Dir)
	}
	if rootGuest == "" {
		return
	}
	m.Wall.SetupRootGuest = rootGuest
	m.SetupHook = joinGuestRel(rootGuest, m.Wall.SetupHookRel)
	m.ResumeHook = joinGuestRel(rootGuest, m.Wall.ResumeHookRel)
	if m.RunHook != "" {
		m.RunHook = m.SetupHook
	}
}

// walledResumeHook selects the verified repository script to run inside a
// sandboxed or microvm wall on resume or restore. Host-mounted workspaces are
// checked against m.SetupHash on the host here; guest init also verifies the
// exact script SHA-256 inside the wall before running it.
func walledResumeHook(m *Manifest) string {
	hook := m.ResumeHook
	if hook == "" {
		return ""
	}
	if m.SetupHash == "" || m.Wall == nil || m.Wall.ResumeScriptSHA256 == "" {
		warnSession(m.ID, "skipped the resume script: the session kept no setup hash to check it against")
		return ""
	}
	if !isMicroVM(m) && len(m.SeedRepos) == 0 && m.Wall.WorkspaceHost != "" && m.Wall.WorkspaceHost != paths.WorkDir(m.ID) {
		hostDir := m.Wall.WorkspaceHost
		repo, top, err := repoOf(hostDir)
		var why string
		switch {
		case err != nil:
			repo, why = hostDir, "could not find its repository: "+err.Error()
		default:
			switch s, rerr := readScripts(top); {
			case rerr != nil:
				why = "could not check it: " + rerr.Error()
			case s.hash != m.SetupHash:
				why = "it changed after the start"
			default:
				return hook
			}
		}
		warnSession(m.ID, "skipped the resume script of "+repo+": "+why)
		return ""
	}
	return hook
}

func relInsideDir(dir, target string) (string, bool) {
	if dir == "" || target == "" {
		return "", false
	}
	rel, err := filepath.Rel(dir, target)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false
	}
	return filepath.ToSlash(rel), true
}

func joinGuestRel(root, rel string) string {
	if root == "" || rel == "" {
		return ""
	}
	return path.Join(root, rel)
}
