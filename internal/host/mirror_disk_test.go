package host

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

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

// TestParseGitBundleHeadStrictAndMicroVMSymlinkCheck verifies Agy #11.
func TestParseGitBundleHeadStrictAndMicroVMSymlinkCheck(t *testing.T) {
	home := testhome.TempDir(t, "bndl-")
	oidOther := strings.Repeat("a", 40)
	oidMain := strings.Repeat("b", 40)

	// 1. Missing requested branch must return an error instead of returning an unrelated ref.
	bundleContent := "# v2 git bundle\n" + oidOther + " refs/heads/other\n\n"
	if err := os.WriteFile(filepath.Join(home, "repo.bundle"), []byte(bundleContent), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if got, err := parseGitBundleHeadFromRoot(root, "repo.bundle", "main", false); err == nil {
		t.Fatalf("parseGitBundleHeadFromRoot(missing main) = %q, want error", got)
	}

	// 2. Oversized header (>64 KiB without blank terminator) fails cleanly.
	var big strings.Builder
	big.WriteString("# v2 git bundle\n")
	for i := range 1500 {
		big.WriteString(oidOther)
		big.WriteString(" refs/tags/tag-with-a-very-long-name-")
		big.WriteString(strings.Repeat("x", 20))
		big.WriteString(string(rune('a' + (i % 26))))
		big.WriteByte('\n')
	}
	big.WriteString(oidMain + " refs/heads/main\n\n")
	if err := os.WriteFile(filepath.Join(home, "huge.bundle"), []byte(big.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := parseGitBundleHeadFromRoot(root, "huge.bundle", "main", false); err == nil {
		t.Fatalf("parseGitBundleHeadFromRoot(oversized) = %q, want error", got)
	}

	// 3. seedMicroVMWorkspaceCopy rejects a symlink at ws.StageRel.
	stageDir := filepath.Join(home, "stage")
	realDir := filepath.Join(home, "real")
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realDir, filepath.Join(stageDir, "wslink")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	err = seedMicroVMWorkspaceCopy(&Manifest{ID: "mvws2345"}, stageDir, filepath.Join(home, "work"), &api.WorkspaceCopySpec{StageRel: "wslink"})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "upload" {
		t.Fatalf("seedMicroVMWorkspaceCopy(symlink) = %v, want upload error", err)
	}
}
