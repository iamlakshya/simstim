package host

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
)

func buildTestGitBundle(t *testing.T, branch string, detached bool) (bundlePath, patchPath, head string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed to build fixture bundle")
	}
	tmp := t.TempDir()
	srcRepo := filepath.Join(tmp, "app")
	if err := os.MkdirAll(srcRepo, 0o700); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, srcRepo, "init", "-b", branch)
	if err := os.WriteFile(filepath.Join(srcRepo, ".gitignore"), []byte("*.tmp\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcRepo, "tracked.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, srcRepo, "add", ".gitignore", "tracked.txt")
	runTestGit(t, srcRepo, "commit", "-m", "initial")
	head = runTestGit(t, srcRepo, "rev-parse", "HEAD")

	if detached {
		runTestGit(t, srcRepo, "checkout", "--quiet", "--detach", head)
	}
	if err := os.WriteFile(filepath.Join(srcRepo, "tracked.txt"), []byte("v2 dirty\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	bundlePath = filepath.Join(tmp, "repo.bundle")
	ref := "refs/heads/" + branch
	if detached {
		ref = "HEAD"
	}
	runTestGit(t, srcRepo, "bundle", "create", bundlePath, ref)

	diffCmd := exec.Command("git", "-c", "diff.mnemonicPrefix=false", "-c", "diff.noprefix=false", "diff", "--binary", "HEAD")
	diffCmd.Dir = srcRepo
	patchBytes, err := diffCmd.Output()
	if err != nil {
		t.Fatalf("git diff: %v", err)
	}
	patchPath = filepath.Join(tmp, "repo.patch")
	if err := os.WriteFile(patchPath, patchBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return bundlePath, patchPath, head
}

func TestStageSandboxedReposForGuestMirroredProcessAndGVisor(t *testing.T) {
	bundlePath, patchPath, wantHead := buildTestGitBundle(t, "main", false)
	detBundle, detPatch, wantDetHead := buildTestGitBundle(t, "main", true)

	for _, tc := range []struct {
		name     string
		level    string
		driver   string
		detached bool
		bundle   string
		patch    string
		head     string
	}{
		{"process_branch", api.LevelProcess, "process", false, bundlePath, patchPath, wantHead},
		{"gvisor_branch", api.LevelGVisor, "gvisor", false, bundlePath, patchPath, wantHead},
		{"process_detached", api.LevelProcess, "process", true, detBundle, detPatch, wantDetHead},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupSeedTestEnv(t)

			origHasGit := sandboxHostHasGit
			sandboxHostHasGit = func() bool { return false }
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
				Schema: 1,
				ID:     id,
				Name:   "app",
				Agent:  AgentInfo{Kind: "claude", Argv: []string{"claude"}},
				Cwd:    "/Users/me/src/app/sub",
				Wall: &WallRecord{
					Level:          tc.level,
					Driver:         tc.driver,
					GuestHome:      "/Users/me",
					WorkspaceHost:  workBase,
					WorkspaceGuest: "/Users/me/src/app",
				},
			}
			if err := m.Save(); err != nil {
				t.Fatal(err)
			}

			stageDir := paths.StageDir(id)
			if err := os.MkdirAll(filepath.Join(stageDir, "seeds"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(stageDir, "untracked", "0"), 0o700); err != nil {
				t.Fatal(err)
			}
			bData, err := os.ReadFile(tc.bundle)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(stageDir, "seeds", "0.bundle"), bData, 0o600); err != nil {
				t.Fatal(err)
			}
			pData, err := os.ReadFile(tc.patch)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(stageDir, "seeds", "0.patch"), pData, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(stageDir, "untracked", "0", "notes.txt"), []byte("untracked\n"), 0o644); err != nil {
				t.Fatal(err)
			}

			branch := "main"
			if tc.detached {
				branch = "HEAD"
			}
			if _, err := StartDeferred(api.SessionStartArgs{
				ID: id,
				Seeds: []api.SeedRepoSpec{{
					Name:         "app",
					Branch:       branch,
					Detached:     tc.detached,
					Origin:       "https://github.com/example/app.git",
					BundleRel:    "seeds/0.bundle",
					PatchRel:     "seeds/0.patch",
					UntrackedRel: "untracked/0",
				}},
			}); err != nil {
				t.Fatalf("StartDeferred zero-git %s: %v", tc.name, err)
			}

			if !HasGuestSeedStage(id) {
				t.Fatal("expected HasGuestSeedStage=true after staging")
			}
			reloaded, err := LoadManifest(id)
			if err != nil {
				t.Fatal(err)
			}
			if waitStartTimeout(reloaded) != 2*time.Minute {
				t.Fatalf("waitStartTimeout = %v, want 2m", waitStartTimeout(reloaded))
			}
			wantHostWS := filepath.Join(workBase, "app")
			if reloaded.Wall.WorkspaceHost != wantHostWS {
				t.Fatalf("WorkspaceHost = %q, want %q", reloaded.Wall.WorkspaceHost, wantHostWS)
			}
			if reloaded.Wall.WorkspaceGuest != "/Users/me/src/app" || reloaded.Cwd != "/Users/me/src/app/sub" {
				t.Fatalf("guest paths = (%q, %q)", reloaded.Wall.WorkspaceGuest, reloaded.Cwd)
			}
			if reloaded.SeedHeads["/Users/me/src/app"] != tc.head {
				t.Fatalf("SeedHeads = %v, want %s", reloaded.SeedHeads, tc.head)
			}

			rawPlan, err := os.ReadFile(filepath.Join(GuestSeedStageDir(id), "plan.json"))
			if err != nil {
				t.Fatalf("read plan.json: %v", err)
			}
			var plan []api.GuestSeedItem
			if err := json.Unmarshal(rawPlan, &plan); err != nil {
				t.Fatalf("decode plan.json: %v", err)
			}
			if len(plan) != 1 {
				t.Fatalf("plan len = %d, want 1", len(plan))
			}
			if plan[0].DestGuest != "/Users/me/src/app" || plan[0].DestRel != "" || plan[0].CwdRel != "sub" {
				t.Fatalf("unexpected plan[0]: %+v", plan[0])
			}
			if plan[0].BundleRel != "0.bundle" || plan[0].PatchRel != "0.patch" || plan[0].UntrackedRel != "untracked-0" {
				t.Fatalf("unexpected staged rels: %+v", plan[0])
			}
			if plan[0].Detached != tc.detached {
				t.Fatalf("plan[0].Detached = %v, want %v", plan[0].Detached, tc.detached)
			}

			RemoveGuestSeedStage(id)
			if HasGuestSeedStage(id) {
				t.Fatal("expected HasGuestSeedStage=false after RemoveGuestSeedStage")
			}
			if waitStartTimeout(reloaded) != walledWaitStartTimeout {
				t.Fatalf("waitStartTimeout after cleanup = %v, want %v", waitStartTimeout(reloaded), walledWaitStartTimeout)
			}
		})
	}
}

func TestStageSandboxedReposForGuestPlainMultiSeedAndDirSeed(t *testing.T) {
	bundleA, _, headA := buildTestGitBundle(t, "main", false)
	bundleB, _, headB := buildTestGitBundle(t, "dev", false)
	setupSeedTestEnv(t)

	origHasGit := sandboxHostHasGit
	sandboxHostHasGit = func() bool { return false }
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

	// 1. Multi-repo plain `new --wall process --seed ../api --seed ../web`.
	id := NewID()
	workBase := paths.WorkDir(id)
	if err := paths.EnsurePrivateDir(workBase); err != nil {
		t.Fatal(err)
	}
	m := &Manifest{
		Schema: 1,
		ID:     id,
		Name:   "api",
		Agent:  AgentInfo{Kind: "claude", Argv: []string{"claude"}},
		Cwd:    "/work/scratch",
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
	stageDir := paths.StageDir(id)
	if err := os.MkdirAll(filepath.Join(stageDir, "seeds"), 0o700); err != nil {
		t.Fatal(err)
	}
	for idx, bp := range []string{bundleA, bundleB} {
		data, err := os.ReadFile(bp)
		if err != nil {
			t.Fatal(err)
		}
		name := "0.bundle"
		if idx == 1 {
			name = "1.bundle"
		}
		if err := os.WriteFile(filepath.Join(stageDir, "seeds", name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := StartDeferred(api.SessionStartArgs{
		ID: id,
		Seeds: []api.SeedRepoSpec{
			{Name: "api", Branch: "main", BundleRel: "seeds/0.bundle", UserName: "Alice", UserEmail: "alice@example.com"},
			{Name: "web", Branch: "dev", BundleRel: "seeds/1.bundle"},
		},
	}); err != nil {
		t.Fatalf("StartDeferred multi-seed: %v", err)
	}
	reloaded, err := LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Wall.WorkspaceGuest != "/work/api" || reloaded.Cwd != "/work/api" {
		t.Fatalf("primary workspace = (%q, %q), want /work/api", reloaded.Wall.WorkspaceGuest, reloaded.Cwd)
	}
	if len(reloaded.Wall.ExtraRW) != 1 || reloaded.Wall.ExtraRW[0].Dest != "/work/web" {
		t.Fatalf("ExtraRW = %+v, want /work/web", reloaded.Wall.ExtraRW)
	}
	if reloaded.SeedHeads["/work/api"] != headA || reloaded.SeedHeads["/work/web"] != headB {
		t.Fatalf("SeedHeads = %v, want api=%s web=%s", reloaded.SeedHeads, headA, headB)
	}
	if gDir, sha, err := ResolvePullGuestRepo(reloaded, "web"); err != nil || gDir != "/work/web" || sha != headB {
		t.Fatalf("ResolvePullGuestRepo(web) = (%q, %q, %v)", gDir, sha, err)
	}

	rawPlan, err := os.ReadFile(filepath.Join(GuestSeedStageDir(id), "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	var plan []api.GuestSeedItem
	if err := json.Unmarshal(rawPlan, &plan); err != nil {
		t.Fatal(err)
	}
	if len(plan) != 2 || plan[0].DestGuest != "/work/api" || plan[1].DestGuest != "/work/web" || plan[0].UserName != "Alice" {
		t.Fatalf("multi-seed plan = %+v", plan)
	}
}
