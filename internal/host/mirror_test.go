package host

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
)

func setupSeedTestEnv(t *testing.T) {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(tmp, "run"))
	if err := os.MkdirAll(filepath.Join(tmp, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	rootfs := filepath.Join(tmp, "fake-rootfs")
	if err := os.MkdirAll(filepath.Join(rootfs, "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootfs, "bin", "sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	origEnsure := ensureWallRootfs
	ensureWallRootfs = func(context.Context, string) (api.ImageRecord, string, error) {
		return api.ImageRecord{
			Ref:            "test/image:latest",
			PlatformDigest: "sha256:" + strings.Repeat("a", 64),
			RootHash:       strings.Repeat("b", 64),
		}, rootfs, nil
	}
	t.Cleanup(func() { ensureWallRootfs = origEnsure })
}

func runTestGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Tester",
		"GIT_AUTHOR_EMAIL=tester@example.com",
		"GIT_COMMITTER_NAME=Tester",
		"GIT_COMMITTER_EMAIL=tester@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestStartDeferredMirroredGitWithDirtyPatchAndUntracked(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	setupSeedTestEnv(t)

	// Build a local laptop repository with commits, modified file, binary change,
	// deleted file, and an executable untracked file.
	srcRepo := filepath.Join(t.TempDir(), "myrepo")
	if err := os.MkdirAll(filepath.Join(srcRepo, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, srcRepo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(srcRepo, "hello.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcRepo, "drop.txt"), []byte("gone\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcRepo, "sub", "keep.txt"), []byte("sub\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, srcRepo, "add", ".")
	runTestGit(t, srcRepo, "commit", "-m", "initial")
	headOID := runTestGit(t, srcRepo, "rev-parse", "HEAD")

	// Dirty tracked edits (unstaged modify, binary staged add, delete).
	if err := os.WriteFile(filepath.Join(srcRepo, "hello.txt"), []byte("v2 dirty\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(srcRepo, "drop.txt")); err != nil {
		t.Fatal(err)
	}
	binPayload := []byte{0x00, 0x01, 0x02, 0xff, 0xfe, 'B', 'I', 'N'}
	if err := os.WriteFile(filepath.Join(srcRepo, "blob.bin"), binPayload, 0o644); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, srcRepo, "add", "blob.bin")

	// Create deferred mirrored process-wall session.
	origProbe := probeProcessWall
	probeProcessWall = func(context.Context) (bool, string, string, string) { return true, "0.9.0", "", "" }
	t.Cleanup(func() { probeProcessWall = origProbe })

	var startedManifest *Manifest
	origStart := startDeferredSession
	startDeferredSession = func(m *Manifest, _ map[string]api.Secret) (*SessionInfo, error) {
		startedManifest = m
		if err := m.Save(); err != nil {
			return nil, err
		}
		info := infoFrom(m, false)
		return &info, nil
	}
	t.Cleanup(func() { startDeferredSession = origStart })

	info, err := New(NewArgs{
		Agent:          "shell",
		Argv:           []string{"/bin/sh"},
		Wall:           "process",
		DeferStart:     true,
		SeedWorkspace:  true,
		GuestHome:      "/Users/me",
		WorkspaceGuest: "/Users/me/src/myrepo",
		GuestCwd:       "/Users/me/src/myrepo/sub",
		GitUserName:    "Alice Dev",
		GitUserEmail:   "alice@example.com",
	})
	if err != nil {
		t.Fatalf("New deferred mirrored: %v", err)
	}
	if info.Wall == nil || info.Wall.GuestHome != "/Users/me" || info.Wall.WorkspaceGuest != "/Users/me/src/myrepo" {
		t.Fatalf("unexpected WallInfo: %+v", info.Wall)
	}

	// Stage bundle + binary patch + untracked executable script.
	stageDir := paths.StageDir(info.ID)
	if err := os.MkdirAll(filepath.Join(stageDir, "seeds"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(stageDir, "untracked", "0", "scripts"), 0o700); err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(stageDir, "seeds", "0.bundle")
	runTestGit(t, srcRepo, "bundle", "create", bundlePath, "refs/heads/main")
	diffCmd := exec.Command("git", "-c", "diff.mnemonicPrefix=false", "-c", "diff.noprefix=false", "diff", "--binary", "HEAD")
	diffCmd.Dir = srcRepo
	patchBytes, err := diffCmd.Output()
	if err != nil {
		t.Fatalf("git diff --binary: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "seeds", "0.patch"), patchBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "untracked", "0", "scripts", "run.sh"), []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	_, err = StartDeferred(api.SessionStartArgs{
		ID: info.ID,
		Seeds: []api.SeedRepoSpec{{
			Name:         "myrepo",
			Branch:       "main",
			Origin:       "https://github.com/example/myrepo.git",
			UserName:     "Alice Dev",
			UserEmail:    "alice@example.com",
			BundleRel:    "seeds/0.bundle",
			PatchRel:     "seeds/0.patch",
			UntrackedRel: "untracked/0",
		}},
		HomeFiles: []api.HomeFile{
			{RelPath: ".claude/settings.json", Data: []byte(`{"theme":"dark"}`), Mode: 0o644},
			{RelPath: ".claude/commands/review.md", Data: []byte("review"), Mode: 0o644},
		},
		HomeCleanDirs: []string{".claude/commands", ".claude/agents"},
		GitUserName:   "Alice Dev",
		GitUserEmail:  "alice@example.com",
	})
	if err != nil {
		t.Fatalf("StartDeferred: %v", err)
	}
	if startedManifest == nil {
		t.Fatal("startDeferredSession was not called")
	}

	// Verify mirrored paths & HOME were preserved (not rewritten to /work/myrepo).
	if startedManifest.Wall.WorkspaceGuest != "/Users/me/src/myrepo" {
		t.Fatalf("WorkspaceGuest = %q, want /Users/me/src/myrepo", startedManifest.Wall.WorkspaceGuest)
	}
	if startedManifest.Cwd != "/Users/me/src/myrepo/sub" {
		t.Fatalf("Cwd = %q, want /Users/me/src/myrepo/sub", startedManifest.Cwd)
	}
	if !slices.Contains(startedManifest.Env, "HOME=/Users/me") {
		t.Fatalf("Env missing mirrored HOME: %v", startedManifest.Env)
	}
	if startedManifest.SeedHeads["/Users/me/src/myrepo"] != headOID {
		t.Fatalf("SeedHeads = %v, want %s", startedManifest.SeedHeads, headOID)
	}

	// Verify real HEAD (no fake WIP commit), dirty patch applied, binary intact, untracked script executable.
	cloned := startedManifest.Wall.WorkspaceHost
	if gotHead := runTestGit(t, cloned, "rev-parse", "HEAD"); gotHead != headOID {
		t.Fatalf("cloned HEAD = %s, want real HEAD %s", gotHead, headOID)
	}
	gotHello, err := os.ReadFile(filepath.Join(cloned, "hello.txt"))
	if err != nil || string(gotHello) != "v2 dirty\n" {
		t.Fatalf("hello.txt = (%q, %v)", gotHello, err)
	}
	if _, err := os.Stat(filepath.Join(cloned, "drop.txt")); !os.IsNotExist(err) {
		t.Fatalf("drop.txt should be deleted, err=%v", err)
	}
	gotBin, err := os.ReadFile(filepath.Join(cloned, "blob.bin"))
	if err != nil || !bytes.Equal(gotBin, binPayload) {
		t.Fatalf("blob.bin mismatch: got %x, err=%v", gotBin, err)
	}
	scriptPath := filepath.Join(cloned, "scripts", "run.sh")
	sfi, err := os.Stat(scriptPath)
	if err != nil || sfi.Mode().Perm()&0o100 == 0 {
		t.Fatalf("untracked run.sh stat = (%v, %v), want executable", sfi, err)
	}
	if gotName := runTestGit(t, cloned, "config", "user.name"); gotName != "Alice Dev" {
		t.Fatalf("git user.name = %q, want Alice Dev", gotName)
	}

	// Verify mirrored settings persisted for supervisor StartReq.
	loaded, err := LoadMirrorHomeFiles(info.ID)
	if err != nil {
		t.Fatalf("LoadMirrorHomeFiles: %v", err)
	}
	if len(loaded) != 2 || loaded[0].RelPath != ".claude/commands/review.md" || loaded[1].RelPath != ".claude/settings.json" {
		t.Fatalf("loaded mirror home files = %+v", loaded)
	}
}

func TestStartDeferredMirroredDetachedHeadAndNonGitCopy(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	setupSeedTestEnv(t)

	origProbe := probeProcessWall
	probeProcessWall = func(context.Context) (bool, string, string, string) { return true, "0.9.0", "", "" }
	t.Cleanup(func() { probeProcessWall = origProbe })

	var lastManifest *Manifest
	origStart := startDeferredSession
	startDeferredSession = func(m *Manifest, _ map[string]api.Secret) (*SessionInfo, error) {
		lastManifest = m
		if err := m.Save(); err != nil {
			return nil, err
		}
		info := infoFrom(m, false)
		return &info, nil
	}
	t.Cleanup(func() { startDeferredSession = origStart })

	// 1. Detached HEAD git repo.
	detRepo := filepath.Join(t.TempDir(), "det")
	if err := os.MkdirAll(detRepo, 0o700); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, detRepo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(detRepo, "a.txt"), []byte("one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, detRepo, "add", "a.txt")
	runTestGit(t, detRepo, "commit", "-m", "one")
	headOID := runTestGit(t, detRepo, "rev-parse", "HEAD")
	runTestGit(t, detRepo, "checkout", "--detach", headOID)

	detInfo, err := New(NewArgs{
		Agent:          "shell",
		Argv:           []string{"/bin/sh"},
		Wall:           "process",
		DeferStart:     true,
		SeedWorkspace:  true,
		GuestHome:      "/Users/me",
		WorkspaceGuest: "/Users/me/det",
	})
	if err != nil {
		t.Fatalf("New detached: %v", err)
	}
	stageDir := paths.StageDir(detInfo.ID)
	if err := os.MkdirAll(filepath.Join(stageDir, "seeds"), 0o700); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, detRepo, "bundle", "create", filepath.Join(stageDir, "seeds", "0.bundle"), "HEAD")

	if _, err := StartDeferred(api.SessionStartArgs{
		ID: detInfo.ID,
		Seeds: []api.SeedRepoSpec{{
			Name:      "det",
			Branch:    "HEAD",
			Detached:  true,
			BundleRel: "seeds/0.bundle",
		}},
	}); err != nil {
		t.Fatalf("StartDeferred detached: %v", err)
	}
	if got := runTestGit(t, lastManifest.Wall.WorkspaceHost, "rev-parse", "HEAD"); got != headOID {
		t.Fatalf("detached HEAD = %s, want %s", got, headOID)
	}

	// 2. Non-git folder copy via WorkspaceCopy.
	copyInfo, err := New(NewArgs{
		Agent:          "shell",
		Argv:           []string{"/bin/sh"},
		Wall:           "process",
		DeferStart:     true,
		SeedWorkspace:  true,
		GuestHome:      "/Users/me",
		WorkspaceGuest: "/Users/me/notes",
	})
	if err != nil {
		t.Fatalf("New non-git: %v", err)
	}
	copyStage := filepath.Join(paths.StageDir(copyInfo.ID), "workspace", "sub")
	if err := os.MkdirAll(copyStage, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(copyStage, "todo.txt"), []byte("buy milk\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := StartDeferred(api.SessionStartArgs{
		ID:            copyInfo.ID,
		WorkspaceCopy: &api.WorkspaceCopySpec{StageRel: "workspace"},
	}); err != nil {
		t.Fatalf("StartDeferred non-git: %v", err)
	}
	gotNote, err := os.ReadFile(filepath.Join(lastManifest.Wall.WorkspaceHost, "sub", "todo.txt"))
	if err != nil || string(gotNote) != "buy milk\n" {
		t.Fatalf("non-git workspace copy = (%q, %v)", gotNote, err)
	}
}

func TestStartDeferredMirroredMicroVMDiskAndRefreshMirror(t *testing.T) {
	setupSeedTestEnv(t)

	// Capture pre-populated microvm disk source dir without needing mkfs.ext4.
	var capturedWorkFile string
	origDisk := ensureMicroVMDiskFromDir
	ensureMicroVMDiskFromDir = func(_ context.Context, _ string, _ int64, sourceDir string) error {
		b, err := os.ReadFile(filepath.Join(sourceDir, "work", "app.txt"))
		if err != nil {
			return err
		}
		capturedWorkFile = string(b)
		return nil
	}
	t.Cleanup(func() { ensureMicroVMDiskFromDir = origDisk })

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
	m := &Manifest{
		Schema: 1,
		ID:     id,
		Name:   "app",
		Agent:  AgentInfo{Kind: "claude", Argv: []string{"claude"}},
		Cwd:    "/Users/me/app",
		Wall: &WallRecord{
			Level:          api.LevelMicroVM,
			Driver:         "chv",
			GuestHome:      "/Users/me",
			WorkspaceGuest: "/Users/me/app",
		},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	wsStage := filepath.Join(paths.StageDir(id), "workspace")
	if err := os.MkdirAll(wsStage, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsStage, "app.txt"), []byte("microvm copy\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := StartDeferred(api.SessionStartArgs{
		ID:            id,
		WorkspaceCopy: &api.WorkspaceCopySpec{StageRel: "workspace"},
		HomeFiles: []api.HomeFile{
			{RelPath: ".claude/settings.json", Data: []byte(`{"v":1}`)},
			{RelPath: ".claude/commands/old.md", Data: []byte("old")},
		},
		HomeCleanDirs: []string{".claude/commands"},
		GitUserName:   "Old Name",
		GitUserEmail:  "old@example.com",
	}); err != nil {
		t.Fatalf("StartDeferred microvm: %v", err)
	}
	if capturedWorkFile != "microvm copy\n" {
		t.Fatalf("captured microvm disk work file = %q", capturedWorkFile)
	}

	// RefreshMirror replaces settings and updates git identity on next start.
	if err := RefreshMirror(api.MirrorRefreshArgs{
		ID: id,
		HomeFiles: []api.HomeFile{
			{RelPath: ".claude/settings.json", Data: []byte(`{"v":2}`)},
			{RelPath: ".claude/commands/new.md", Data: []byte("new")},
		},
		HomeCleanDirs: []string{".claude/commands", ".claude/agents"},
		GitUserName:   "New Name",
		GitUserEmail:  "new@example.com",
	}); err != nil {
		t.Fatalf("RefreshMirror: %v", err)
	}
	loaded, err := LoadMirrorHomeFiles(id)
	if err != nil {
		t.Fatalf("LoadMirrorHomeFiles after refresh: %v", err)
	}
	if len(loaded) != 2 || loaded[0].RelPath != ".claude/commands/new.md" || string(loaded[1].Data) != `{"v":2}` {
		t.Fatalf("refreshed mirror files = %+v", loaded)
	}
	updated, err := LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Wall.GitUserName != "New Name" || updated.Wall.GitUserEmail != "new@example.com" {
		t.Fatalf("updated git identity = (%q, %q)", updated.Wall.GitUserName, updated.Wall.GitUserEmail)
	}

	// RefreshMirror refuses credentials.
	if err := RefreshMirror(api.MirrorRefreshArgs{
		ID:        id,
		HomeFiles: []api.HomeFile{{RelPath: ".codex/auth.json", Data: []byte("{}")}},
	}); err == nil {
		t.Fatal("expected RefreshMirror to refuse .codex/auth.json")
	}
	if !sessionOps["mirror.refresh"] {
		t.Fatal("mirror.refresh must be listed in sessionOps so sessions cannot call it")
	}
}

func TestSeedMicroVMReposStagesForGuestWhenHostLacksGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed to build fixture bundle")
	}
	setupSeedTestEnv(t)

	// Create a git bundle fixture using local git, then simulate a zero-git host.
	srcRepo := filepath.Join(t.TempDir(), "app")
	if err := os.MkdirAll(srcRepo, 0o700); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, srcRepo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(srcRepo, "f.txt"), []byte("hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, srcRepo, "add", "f.txt")
	runTestGit(t, srcRepo, "commit", "-m", "init")
	wantHead := runTestGit(t, srcRepo, "rev-parse", "HEAD")

	origHasGit := microVMHostHasGit
	microVMHostHasGit = func() bool { return false }
	t.Cleanup(func() { microVMHostHasGit = origHasGit })

	var gotPlanBytes []byte
	origDisk := ensureMicroVMDiskFromDir
	ensureMicroVMDiskFromDir = func(_ context.Context, _ string, _ int64, sourceDir string) error {
		var err error
		gotPlanBytes, err = os.ReadFile(filepath.Join(sourceDir, "seed-stage", "plan.json"))
		return err
	}
	t.Cleanup(func() { ensureMicroVMDiskFromDir = origDisk })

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
	m := &Manifest{
		Schema: 1,
		ID:     id,
		Name:   "app",
		Agent:  AgentInfo{Kind: "claude", Argv: []string{"claude"}},
		Cwd:    "/Users/me/src/app/sub",
		Wall: &WallRecord{
			Level:          api.LevelMicroVM,
			Driver:         "chv",
			GuestHome:      "/Users/me",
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
	runTestGit(t, srcRepo, "bundle", "create", filepath.Join(stageDir, "seeds", "0.bundle"), "refs/heads/main")

	if _, err := StartDeferred(api.SessionStartArgs{
		ID: id,
		Seeds: []api.SeedRepoSpec{{
			Name:      "app",
			Branch:    "main",
			BundleRel: "seeds/0.bundle",
		}},
	}); err != nil {
		t.Fatalf("StartDeferred zero-git microvm: %v", err)
	}
	if !strings.Contains(string(gotPlanBytes), `"cwd_rel":"sub"`) || !strings.Contains(string(gotPlanBytes), `"bundle_rel":"0.bundle"`) {
		t.Fatalf("unexpected guest seed plan.json: %s", gotPlanBytes)
	}
	reloaded, err := LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.SeedHeads["/Users/me/src/app"] != wantHead {
		t.Fatalf("SeedHeads = %v, want %s", reloaded.SeedHeads, wantHead)
	}
}

func TestCopyInResolveTargetNestedWorkspaceUnderGuestHome(t *testing.T) {
	setupSeedTestEnv(t)
	m := &Manifest{
		ID:  "nest0001",
		Cwd: "/Users/me/src/app",
		Wall: &WallRecord{
			Level:          "process",
			Driver:         "process",
			GuestHome:      "/Users/me",
			WorkspaceHost:  "/tmp/host-work",
			WorkspaceGuest: "/Users/me/src/app",
		},
	}
	wsDst, err := resolveCopyTarget(m, "/Users/me/src/app/data.csv")
	if err != nil {
		t.Fatalf("resolveCopyTarget workspace: %v", err)
	}
	if wsDst != "/tmp/host-work/data.csv" {
		t.Fatalf("workspace copy target = %q, want /tmp/host-work/data.csv", wsDst)
	}
	homeDst, err := resolveCopyTarget(m, "/Users/me/.claude/notes.md")
	if err != nil {
		t.Fatalf("resolveCopyTarget home: %v", err)
	}
	wantHome := filepath.Join(paths.SessionDir(m.ID), "home", ".claude", "notes.md")
	if homeDst != wantHome {
		t.Fatalf("home copy target = %q, want %q", homeDst, wantHome)
	}
}

func TestStartDeferredPersistsLeftOnLaptopAndForkPreservesIt(t *testing.T) {
	setupSeedTestEnv(t)

	origProbe := probeProcessWall
	probeProcessWall = func(context.Context) (bool, string, string, string) { return true, "0.9.0", "", "" }
	t.Cleanup(func() { probeProcessWall = origProbe })

	var startedManifest *Manifest
	origStart := startDeferredSession
	startDeferredSession = func(m *Manifest, _ map[string]api.Secret) (*SessionInfo, error) {
		startedManifest = m
		if err := m.Save(); err != nil {
			return nil, err
		}
		info := infoFrom(m, false)
		return &info, nil
	}
	t.Cleanup(func() { startDeferredSession = origStart })

	info, err := New(NewArgs{
		Agent:          "shell",
		Argv:           []string{"/bin/sh"},
		Wall:           "process",
		DeferStart:     true,
		SeedWorkspace:  true,
		GuestHome:      "/Users/me",
		WorkspaceGuest: "/Users/me/notes",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	copyStage := filepath.Join(paths.StageDir(info.ID), "workspace")
	if err := os.MkdirAll(copyStage, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(copyStage, "readme.txt"), []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	gotInfo, err := StartDeferred(api.SessionStartArgs{
		ID:            info.ID,
		WorkspaceCopy: &api.WorkspaceCopySpec{StageRel: "workspace"},
		LeftOnLaptop:  []string{"certs/dev.pem", ".env.local", ".env.local", "../bad", "bad\nline"},
	})
	if err != nil {
		t.Fatalf("StartDeferred: %v", err)
	}
	want := []string{".env.local", "certs/dev.pem"}
	if !slices.Equal(gotInfo.LeftOnLaptop, want) {
		t.Fatalf("StartDeferred info.LeftOnLaptop = %v, want %v", gotInfo.LeftOnLaptop, want)
	}
	if startedManifest == nil || !slices.Equal(startedManifest.LeftOnLaptop, want) {
		t.Fatalf("manifest LeftOnLaptop = %v, want %v", startedManifest.LeftOnLaptop, want)
	}
	reloaded, err := LoadManifest(info.ID)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	if !slices.Equal(reloaded.LeftOnLaptop, want) {
		t.Fatalf("reloaded LeftOnLaptop = %v, want %v", reloaded.LeftOnLaptop, want)
	}
	forked, err := cloneManifestForFork(reloaded, NewID(), "fork-1", []string{"/bin/sh"}, "test", time.Now().UTC())
	if err != nil {
		t.Fatalf("cloneManifestForFork: %v", err)
	}
	if !slices.Equal(forked.LeftOnLaptop, want) {
		t.Fatalf("forked LeftOnLaptop = %v, want %v", forked.LeftOnLaptop, want)
	}
}
