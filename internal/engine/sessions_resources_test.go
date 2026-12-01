package engine_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

func TestPrepareStartResourcesEmitsSeedProgress(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repoDir := filepath.Join(t.TempDir(), "sample-repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), "git", append([]string{"-C", repoDir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "README.md")
	runGit("-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-m", "init")
	if err := os.WriteFile(filepath.Join(repoDir, "notes.txt"), []byte("untracked\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	eng := engine.New(engine.Deps{Store: newTestStore(t, "")})
	var seen []client.SeedProgress
	obs := engine.FuncObserver{
		OnStep: func(s engine.Step) {
			if ev, ok := s.Detail["seed_progress"].(client.SeedProgress); ok {
				seen = append(seen, ev)
			}
		},
	}
	res, err := eng.PrepareStartResources(context.Background(), client.Host{Name: "vps"}, client.Settings{}, engine.StartResourceOptions{
		SeedDirs:  []string{repoDir},
		SeedDirty: true,
	}, obs)
	if err != nil {
		t.Fatalf("PrepareStartResources: %v", err)
	}
	defer res.Cleanup()
	if len(seen) != 1 || seen[0].Kind != client.SeedProgressUntracked || seen[0].Repo != "sample-repo" || !slices.Equal(seen[0].Files, []string{"notes.txt"}) {
		t.Fatalf("seed progress events = %+v, want 1 untracked event for notes.txt", seen)
	}
	if !res.SeedWorkspace || res.DefaultName != "sample-repo" {
		t.Fatalf("seed defaults: workspace=%v name=%q", res.SeedWorkspace, res.DefaultName)
	}
}
