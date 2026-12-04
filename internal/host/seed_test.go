package host

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestResolveSessionLimitsAndIdentityEnv(t *testing.T) {
	// Walled sessions default to agent table / 2 CPUs + 4 GiB when omitted.
	lim := resolveSessionLimits(0, 0, 10<<30, "claude", true)
	if lim.CPUs != 2 {
		t.Errorf("walled default CPUs = %d, want 2", lim.CPUs)
	}
	if lim.DiskMax != 10<<30 {
		t.Errorf("walled DiskMax = %d, want 10 GiB", lim.DiskMax)
	}
	// Explicit sizes override defaults.
	lim = resolveSessionLimits(512<<20, 4, 0, "claude", true)
	if lim.CPUs != 4 || lim.CPUsAsked != 4 || lim.MemoryAsked != 512<<20 {
		t.Errorf("explicit limits = %+v", lim)
	}

	// Identity vars win over user env, and walled sessions receive BROWSER.
	userEnv := map[string]string{
		"LOG_LEVEL":          "debug",
		brand.Env("SESSION"): "spoofed",
		brand.Env("HOST"):    "spoofed",
		"BROWSER":            "/usr/bin/fake",
	}
	got := applyUserAndIdentityEnv([]string{"PATH=/usr/bin", "LOG_LEVEL=info"}, userEnv, "abcd2345", "my-box", "claude", "auth-fix", true)
	m := map[string]string{}
	for _, kv := range got {
		k, v, _ := strings.Cut(kv, "=")
		m[k] = v
	}
	if m["LOG_LEVEL"] != "debug" {
		t.Errorf("LOG_LEVEL = %q, want debug", m["LOG_LEVEL"])
	}
	if m[brand.Env("SESSION")] != "abcd2345" || m[brand.Env("HOST")] != "my-box" ||
		m[brand.Env("AGENT")] != "claude" || m[brand.Env("SANDBOX")] != "auth-fix" {
		t.Errorf("identity env = %+v", m)
	}
	wantBrowser := filepath.Join(paths.GuestRuntimeDir("abcd2345"), "browser")
	if m["BROWSER"] != wantBrowser {
		t.Errorf("BROWSER = %q, want %q", m["BROWSER"], wantBrowser)
	}
}

func TestResolvePullRepoDir(t *testing.T) {
	m := &Manifest{
		ID:   "abcd2345",
		Name: "multi",
		Cwd:  "/tmp/work",
		SeedRepos: []api.SeedRepoRecord{
			{Name: "api", Dir: "/tmp/work/api", Branch: "main"},
			{Name: "web", Dir: "/tmp/work/web", Branch: "main"},
		},
	}
	// Ambiguous without --repo.
	_, err := resolvePullRepoDir(m, "")
	if err == nil || !strings.Contains(err.Error(), "2 repositories") {
		t.Fatalf("resolvePullRepoDir('') = %v, want repo_ambiguous", err)
	}
	// Explicit --repo selects matching clone.
	dir, err := resolvePullRepoDir(m, "web")
	if err != nil || dir != "/tmp/work/web" {
		t.Fatalf("resolvePullRepoDir('web') = %q, %v", dir, err)
	}
	// Unknown --repo reports repo_not_found.
	_, err = resolvePullRepoDir(m, "nope")
	if err == nil || !strings.Contains(err.Error(), "no repository named") {
		t.Fatalf("resolvePullRepoDir('nope') = %v, want repo_not_found", err)
	}
}

func TestApplyStagedCopiesWritesWalledHomeAndAudit(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	id := "abcd2345"
	stageDir := paths.StageDir(id)
	if err := os.MkdirAll(filepath.Join(stageDir, "copy", "0", "skills"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "copy", "0", "skills", "tip.md"), []byte("hello skill"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &Manifest{
		ID:   id,
		Name: "walled-copy",
		Cwd:  paths.WorkDir(id),
		Wall: &WallRecord{Level: "none", Driver: "plain"},
	}
	if err := applyStagedCopies(m, stageDir, []api.CopyInFile{
		{StageRel: "copy/0/skills", GuestPath: "/home/agent/.claude/skills", IsDir: true},
	}); err != nil {
		t.Fatalf("applyStagedCopies: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(paths.SessionDir(id), "home", ".claude", "skills", "tip.md"))
	if err != nil || string(got) != "hello skill" {
		t.Fatalf("copied skill = %q, err=%v", got, err)
	}
	aud, err := os.ReadFile(paths.AuditLog(id))
	if err != nil || !strings.Contains(string(aud), `"event":"copy_in"`) || !strings.Contains(string(aud), "/home/agent/.claude/skills/tip.md") {
		t.Fatalf("audit log = %q, err=%v", aud, err)
	}
	if !sessionOps["session.start"] || !sessionOps["copy.apply"] {
		t.Errorf("session.start and copy.apply must be refused inside sessions via sessionOps")
	}
}

func TestAttachSeedWorkspacesMultiRepoSandboxed(t *testing.T) {
	for _, driver := range []string{"process", "gvisor"} {
		t.Run(driver, func(t *testing.T) {
			workBase := filepath.Join(t.TempDir(), "work")
			apiDir := filepath.Join(workBase, "api")
			webDir := filepath.Join(workBase, "web")
			m := &Manifest{
				ID:   "seed2345",
				Name: "duo",
				Cwd:  "/work/scratch",
				Wall: &WallRecord{
					Level:          driver,
					Driver:         driver,
					WorkspaceHost:  workBase,
					WorkspaceGuest: "/work/scratch",
				},
			}
			records := []api.SeedRepoRecord{
				{Name: "api", Dir: apiDir, Branch: "main"},
				{Name: "web", Dir: webDir, Branch: "main"},
			}
			m.SeedRepos = records
			attachSeedWorkspaces(m, workBase, records)

			if m.Wall.WorkspaceHost != apiDir || m.Wall.WorkspaceGuest != "/work/api" || m.Cwd != "/work/api" {
				t.Fatalf("primary workspace = host:%q guest:%q cwd:%q, want %q /work/api",
					m.Wall.WorkspaceHost, m.Wall.WorkspaceGuest, m.Cwd, apiDir)
			}
			if len(m.Wall.ExtraRW) != 1 || m.Wall.ExtraRW[0].Source != webDir || m.Wall.ExtraRW[0].Dest != "/work/web" {
				t.Fatalf("ExtraRW = %+v, want [{Source:%q Dest:/work/web}]", m.Wall.ExtraRW, webDir)
			}
			if got, err := resolvePullRepoDir(m, "web"); err != nil || got != webDir {
				t.Fatalf("resolvePullRepoDir(web) = %q, %v", got, err)
			}
			if got, err := resolvePullRepoDir(m, "api"); err != nil || got != apiDir {
				t.Fatalf("resolvePullRepoDir(api) = %q, %v", got, err)
			}
		})
	}
}

func TestSeedCloneHandlesDashValues(t *testing.T) {
	tmp := t.TempDir()
	srcRepo := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcRepo, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Tester",
			"GIT_AUTHOR_EMAIL=t@example.com",
			"GIT_COMMITTER_NAME=Tester",
			"GIT_COMMITTER_EMAIL=t@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	runGit(srcRepo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(srcRepo, "a.txt"), []byte("hi\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(srcRepo, "add", ".")
	runGit(srcRepo, "commit", "-m", "init")
	bundle := filepath.Join(tmp, "src.bundle")
	runGit(srcRepo, "bundle", "create", bundle, "main")

	destDir := filepath.Join(tmp, "cloned")
	res, err := seedClone(context.Background(), &seedCloneArgs{
		BundlePath: bundle,
		DestDir:    destDir,
		Branch:     "main",
		Origin:     "https://example.invalid/org/src.git",
		UserName:   "-dash-user",
		UserEmail:  "-dash@example.com",
	})
	if err != nil || res.Head == "" {
		t.Fatalf("seedClone with leading-dash config values: res=%+v err=%v", res, err)
	}
	if got := runGit(destDir, "config", "user.name"); got != "-dash-user" {
		t.Errorf("user.name = %q, want -dash-user", got)
	}
	if got := runGit(destDir, "config", "user.email"); got != "-dash@example.com" {
		t.Errorf("user.email = %q, want -dash@example.com", got)
	}
}

func TestApplyCopyInKeepsPendingWhenCopyFilesEmpty(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	id := "pend2345"
	m := &Manifest{
		Schema:        1,
		ID:            id,
		Name:          "pending",
		Cwd:           home,
		CopyIn:        []api.CopyInSpec{{Source: "/tmp/a.txt", Guest: "/mnt/a.txt"}},
		CopiesPending: true,
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	if err := ApplyCopyIn(api.CopyApplyArgs{ID: id}); err != nil {
		t.Fatalf("ApplyCopyIn empty: %v", err)
	}
	after, err := LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	if !after.CopiesPending {
		t.Fatal("ApplyCopyIn silently cleared CopiesPending when m.CopyIn is non-empty and CopyFiles is nil")
	}

	// Updating an existing single-file ExtraRW bind mount (process/gvisor) via
	// ApplyCopyIn must preserve the mounted inode so a running sandbox sees the
	// new contents immediately, including shrinking updates and read-only (0400)
	// files, while a failed staged copy leaves the mounted file untouched.
	for _, driver := range []string{"process", "gvisor"} {
		t.Run("preserves_extra_rw_single_file_inode_"+driver, func(t *testing.T) {
			sid := NewID()
			hostFile := filepath.Join(paths.SessionDir(sid), "mnt", "secret.json")
			if err := os.MkdirAll(filepath.Dir(hostFile), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(hostFile, []byte("initial-longer-payload-before-reboot"), 0o400); err != nil {
				t.Fatal(err)
			}
			beforeInfo, err := os.Stat(hostFile)
			if err != nil {
				t.Fatal(err)
			}
			// Hold an open descriptor to the original inode to model an active
			// single-file bind mount in a running sandbox.
			mountedFD, err := os.Open(hostFile)
			if err != nil {
				t.Fatal(err)
			}
			defer mountedFD.Close()

			sm := &Manifest{
				Schema:        1,
				ID:            sid,
				Name:          "bound-" + driver,
				Cwd:           "/work/app",
				CopyIn:        []api.CopyInSpec{{Source: "/tmp/secret.json", Guest: "/mnt/secret.json"}},
				CopiesPending: true,
				Wall: &WallRecord{
					Level:          api.LevelProcess,
					Driver:         driver,
					WorkspaceHost:  paths.WorkDir(sid),
					WorkspaceGuest: "/work/app",
					ExtraRW:        []WallMount{{Source: hostFile, Dest: "/mnt/secret.json"}},
				},
			}
			if err := sm.Save(); err != nil {
				t.Fatal(err)
			}

			// 1. A failed copy (missing staged file) leaves the mounted inode untouched.
			if err := os.MkdirAll(paths.StageDir(sid), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := ApplyCopyIn(api.CopyApplyArgs{
				ID:        sid,
				CopyFiles: []api.CopyInFile{{StageRel: "copy/0/missing.json", GuestPath: "/mnt/secret.json"}},
			}); err == nil {
				t.Fatal("ApplyCopyIn with missing staged file succeeded, want error")
			}
			if got, rerr := os.ReadFile(hostFile); rerr != nil || string(got) != "initial-longer-payload-before-reboot" {
				t.Fatalf("mounted file after failed ApplyCopyIn = (%q, %v)", got, rerr)
			}

			// 2. A shrinking update over the read-only (0400) single-file mount
			// updates the SAME inode in place and restores target permissions.
			stagePath := filepath.Join(paths.StageDir(sid), "copy", "0", "secret.json")
			if err := os.MkdirAll(filepath.Dir(stagePath), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(stagePath, []byte("short-v2"), 0o400); err != nil {
				t.Fatal(err)
			}
			if err := ApplyCopyIn(api.CopyApplyArgs{
				ID:        sid,
				CopyFiles: []api.CopyInFile{{StageRel: "copy/0/secret.json", GuestPath: "/mnt/secret.json"}},
			}); err != nil {
				t.Fatalf("ApplyCopyIn(shorter, 0400): %v", err)
			}
			afterInfo, err := os.Stat(hostFile)
			if err != nil {
				t.Fatal(err)
			}
			if !os.SameFile(beforeInfo, afterInfo) {
				t.Fatalf("ApplyCopyIn replaced single-file ExtraRW inode (before=%d after=%d)", fileInode(beforeInfo), fileInode(afterInfo))
			}
			if afterInfo.Mode().Perm() != 0o400 {
				t.Fatalf("mounted file perm = %04o, want 0400", afterInfo.Mode().Perm())
			}
			if _, err := mountedFD.Seek(0, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			viaMount, err := io.ReadAll(mountedFD)
			if err != nil {
				t.Fatal(err)
			}
			if string(viaMount) != "short-v2" {
				t.Fatalf("contents via mounted inode = %q, want short-v2", string(viaMount))
			}
			reloaded, err := LoadManifest(sid)
			if err != nil {
				t.Fatal(err)
			}
			if reloaded.CopiesPending {
				t.Fatal("CopiesPending still true after successful ApplyCopyIn")
			}

			// 3. A growing update also updates the same inode in place.
			if err := os.MkdirAll(filepath.Dir(stagePath), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(stagePath, []byte("much-longer-updated-secret-payload-v3"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := ApplyCopyIn(api.CopyApplyArgs{
				ID:        sid,
				CopyFiles: []api.CopyInFile{{StageRel: "copy/0/secret.json", GuestPath: "/mnt/secret.json"}},
			}); err != nil {
				t.Fatalf("ApplyCopyIn(longer, 0600): %v", err)
			}
			afterGrowInfo, err := os.Stat(hostFile)
			if err != nil {
				t.Fatal(err)
			}
			if !os.SameFile(beforeInfo, afterGrowInfo) {
				t.Fatalf("ApplyCopyIn(grow) replaced single-file ExtraRW inode")
			}
			if afterGrowInfo.Mode().Perm() != 0o600 {
				t.Fatalf("mounted file perm after grow = %04o, want 0600", afterGrowInfo.Mode().Perm())
			}
			if _, err := mountedFD.Seek(0, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			viaMount, err = io.ReadAll(mountedFD)
			if err != nil {
				t.Fatal(err)
			}
			if string(viaMount) != "much-longer-updated-secret-payload-v3" {
				t.Fatalf("contents via mounted inode after grow = %q, want much-longer-updated-secret-payload-v3", string(viaMount))
			}
		})
	}
}

func TestFilterSandboxEnvProtectsIdentityAndBrowser(t *testing.T) {
	sandboxEnv := map[string]string{
		"GOPROXY":            "https://sandbox.example",
		"FROM_SANDBOX":       "1",
		"BROWSER":            "/bin/evil-sandbox",
		brand.Env("HOST"):    "spoof-sandbox",
		brand.Env("SANDBOX"): "spoof-sandbox",
	}
	sessionEnv := map[string]string{
		"GOPROXY":            "https://session.example",
		"FROM_SESSION":       "2",
		"BROWSER":            "/bin/evil-session",
		brand.Env("AGENT"):   "spoof-session",
		brand.Env("SESSION"): "spoof-session",
	}
	got := filterSandboxEnv(sessionEnv, sandboxEnv)
	if got["GOPROXY"] != "https://session.example" {
		t.Errorf("GOPROXY = %q, want session override https://session.example", got["GOPROXY"])
	}
	if got["FROM_SANDBOX"] != "1" || got["FROM_SESSION"] != "2" {
		t.Errorf("non-protected vars = %+v", got)
	}
	for _, blocked := range []string{"BROWSER", brand.Env("HOST"), brand.Env("SANDBOX"), brand.Env("AGENT"), brand.Env("SESSION")} {
		if v, exists := got[blocked]; exists {
			t.Errorf("protected var %s leaked into SandboxEnv with value %q", blocked, v)
		}
	}
}

func TestConfigureSeedRepoFailsOnMissingPatchAndSkipsEmptyPatch(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	destDir := t.TempDir()
	initCmd := exec.Command("git", "init", destDir)
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}

	// Missing PatchPath must fail closed with seed_failed.
	missingPatch := filepath.Join(t.TempDir(), "missing.patch")
	err := configureSeedRepo(context.Background(), &seedCloneArgs{
		DestDir:   destDir,
		PatchPath: missingPatch,
	})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "seed_failed" {
		t.Fatalf("configureSeedRepo(missing patch) = %#v, want seed_failed", err)
	}

	// Empty existing patch file succeeds without invoking git apply.
	emptyPatch := filepath.Join(t.TempDir(), "empty.patch")
	if err := os.WriteFile(emptyPatch, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := configureSeedRepo(context.Background(), &seedCloneArgs{
		DestDir:   destDir,
		PatchPath: emptyPatch,
	}); err != nil {
		t.Fatalf("configureSeedRepo(empty patch): %v", err)
	}

	// Failed multi-seed StartDeferred rolls back earlier cloned directories so
	// re-staging and retrying succeeds.
	t.Run("rollback_and_retry", func(t *testing.T) {
		bundleA, _, headA := buildTestGitBundle(t, "main", false)
		bundleB, _, headB := buildTestGitBundle(t, "dev", false)
		setupSeedTestEnv(t)

		origHasGit := sandboxHostHasGit
		sandboxHostHasGit = func() bool { return true }
		t.Cleanup(func() { sandboxHostHasGit = origHasGit })

		origStart := startDeferredSession
		startDeferredSession = func(m *Manifest, _ map[string]api.Secret) (*SessionInfo, error) {
			if err := m.Save(); err != nil {
				return nil, err
			}
			info := infoFrom(m, false)
			return &info, nil
		}
		t.Cleanup(func() { startDeferredSession = origStart })

		id := NewID()
		workBase := paths.WorkDir(id)
		if err := paths.EnsurePrivateDir(workBase); err != nil {
			t.Fatal(err)
		}
		m := &Manifest{
			Schema:        1,
			ID:            id,
			Name:          "rollback-seed",
			CopiesPending: true,
			Agent:         AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			Cwd:           "/work/scratch",
			Status:        Status{State: StateStopped, Reason: "waiting for laptop files", Since: time.Now().UTC()},
			Wall: &WallRecord{
				Level:          api.LevelProcess,
				Driver:         "process",
				WorkspaceHost:  workBase,
				WorkspaceGuest: "/work/scratch",
			},
		}
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}

		stageBundle := func(name, src string) {
			t.Helper()
			data, err := os.ReadFile(src)
			if err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(paths.StageDir(id), "seeds")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}

		// First attempt: repo1 bundle exists, repo2 bundle is missing.
		stageBundle("0.bundle", bundleA)
		seeds := []api.SeedRepoSpec{
			{Name: "repo1", Branch: "main", BundleRel: "seeds/0.bundle"},
			{Name: "repo2", Branch: "dev", BundleRel: "seeds/1.bundle"},
		}
		if _, err := StartDeferred(api.SessionStartArgs{ID: id, Seeds: seeds}); err == nil {
			t.Fatal("StartDeferred succeeded with missing second bundle, want error")
		}
		if _, err := os.Stat(filepath.Join(workBase, "repo1")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("work/repo1 survived failed multi-seed StartDeferred: %v", err)
		}

		// Second attempt: both seeds clone, then CopyFiles fails; both repos must roll back.
		stageBundle("0.bundle", bundleA)
		stageBundle("1.bundle", bundleB)
		if _, err := StartDeferred(api.SessionStartArgs{
			ID:        id,
			Seeds:     seeds,
			CopyFiles: []api.CopyInFile{{StageRel: "copy/0/missing.txt", GuestPath: "/mnt/missing.txt"}},
		}); err == nil {
			t.Fatal("StartDeferred succeeded with missing staged copy file, want error")
		}
		for _, repo := range []string{"repo1", "repo2"} {
			if _, err := os.Stat(filepath.Join(workBase, repo)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("work/%s survived failed CopyFiles in StartDeferred: %v", repo, err)
			}
		}

		// Third attempt: both seeds clone, then mirror settings update fails; both repos must roll back.
		stageBundle("0.bundle", bundleA)
		stageBundle("1.bundle", bundleB)
		if _, err := StartDeferred(api.SessionStartArgs{
			ID:        id,
			Seeds:     seeds,
			HomeFiles: []api.HomeFile{{RelPath: "../escape", Data: []byte("x")}},
		}); err == nil {
			t.Fatal("StartDeferred succeeded with invalid mirror HomeFiles path, want error")
		}
		for _, repo := range []string{"repo1", "repo2"} {
			if _, err := os.Stat(filepath.Join(workBase, repo)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("work/%s survived failed mirror settings update in StartDeferred: %v", repo, err)
			}
		}

		// Fourth attempt: startDeferredSession fails before persisting manifest (stays pending);
		// both repos must roll back so a retry succeeds.
		prevStart := startDeferredSession
		startDeferredSession = func(*Manifest, map[string]api.Secret) (*SessionInfo, error) {
			return nil, UserError(api.CodeNoRoom, "no room", "Try later.")
		}
		stageBundle("0.bundle", bundleA)
		stageBundle("1.bundle", bundleB)
		if _, err := StartDeferred(api.SessionStartArgs{ID: id, Seeds: seeds}); err == nil {
			t.Fatal("StartDeferred succeeded despite startDeferredSession refusal, want error")
		}
		startDeferredSession = prevStart
		for _, repo := range []string{"repo1", "repo2"} {
			if _, err := os.Stat(filepath.Join(workBase, repo)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("work/%s survived pre-save start refusal in StartDeferred: %v", repo, err)
			}
		}

		// Re-stage both bundles and retry: succeeds cleanly.
		stageBundle("0.bundle", bundleA)
		stageBundle("1.bundle", bundleB)
		if _, err := StartDeferred(api.SessionStartArgs{ID: id, Seeds: seeds}); err != nil {
			t.Fatalf("retry StartDeferred after rollback: %v", err)
		}
		reloaded, err := LoadManifest(id)
		if err != nil {
			t.Fatal(err)
		}
		if len(reloaded.SeedRepos) != 2 || reloaded.SeedRepos[0].SeedHead != headA || reloaded.SeedRepos[1].SeedHead != headB {
			t.Fatalf("reloaded SeedRepos = %+v, want repo1=%s repo2=%s", reloaded.SeedRepos, headA, headB)
		}
	})
}

func TestStartDeferredRefusesAlreadyStartedSession(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))

	now := time.Now().UTC()
	for _, tc := range []struct {
		name   string
		status Status
	}{
		{name: "stopped_by_user", status: Status{State: StateStopped, Source: "user", Reason: "stopped by request", Since: now}},
		{name: "exited", status: Status{State: StateExited, Source: "exit", Reason: "exit 0", Since: now}},
		{name: "errored", status: Status{State: StateErrored, Source: "host", Reason: "failed", Since: now}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := NewID()
			m := &Manifest{
				Schema: 1, ID: id, Name: "already-" + tc.name, CreatedAt: now,
				Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
				Cwd:    "/work/app",
				Status: tc.status,
				Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
			}
			if err := m.Save(); err != nil {
				t.Fatal(err)
			}
			var pe *proto.Error
			if _, err := StartDeferred(api.SessionStartArgs{
				ID:      id,
				Secrets: map[string]api.Secret{"EXPOSED": "val"},
			}); !errors.As(err, &pe) || pe.Code != "bad_request" || !strings.Contains(pe.Message, "has already started") {
				t.Fatalf("StartDeferred(%s) = %v, want bad_request", tc.name, err)
			}
			reloaded, err := LoadManifest(id)
			if err != nil {
				t.Fatal(err)
			}
			if len(reloaded.Secrets) != 0 {
				t.Fatalf("rejected StartDeferred mutated manifest secrets: %v", reloaded.Secrets)
			}
		})
	}
}
