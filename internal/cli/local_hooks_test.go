package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

func TestSupportsMirrorWall(t *testing.T) {
	for _, level := range []string{api.LevelProcess, api.LevelGVisor, api.LevelMicroVM} {
		if !supportsMirrorWall(level) {
			t.Errorf("supportsMirrorWall(%q) = false, want true", level)
		}
	}
	for _, level := range []string{"", api.LevelNone, "plain", "auto"} {
		if supportsMirrorWall(level) {
			t.Errorf("supportsMirrorWall(%q) = true, want false", level)
		}
	}
}

func TestDefaultPrepareLocalResumePopulatesMirrorRefresh(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(home, ".gitconfig"))
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	if err := os.MkdirAll(filepath.Join(home, ".claude", "commands"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".claude", "settings.json"), []byte(`{"theme":"dark"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".claude", "commands", "lint.md"), []byte("run lint\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[user]\n\tname = Ada Dev\n\temail = ada@example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	agent, ok := agents.Find("claude")
	if !ok {
		t.Fatal("claude agent missing from table")
	}
	var args client.ResumeArgs
	if err := defaultPrepareLocalResume(context.Background(), &cobra.Command{}, client.Host{Name: "box"}, agent, t.TempDir(), &args); err != nil {
		t.Fatalf("defaultPrepareLocalResume: %v", err)
	}
	if !args.RefreshMirror {
		t.Fatal("expected RefreshMirror=true")
	}
	if args.GitUserName != "Ada Dev" || args.GitUserEmail != "ada@example.com" {
		t.Fatalf("git identity = (%q, %q), want (Ada Dev, ada@example.com)", args.GitUserName, args.GitUserEmail)
	}
	if len(args.HomeFiles) < 2 {
		t.Fatalf("expected mirrored claude settings in HomeFiles, got %+v", args.HomeFiles)
	}
	if len(args.HomeCleanDirs) == 0 {
		t.Fatal("expected HomeCleanDirs for claude mirrored directories")
	}
}

func TestApplyPreparedP114Sizing(t *testing.T) {
	var a client.NewArgs
	prep := &preparedSessionResources{
		CPUs:     4,
		MemMax:   2 << 30,
		DiskMax:  10 << 30,
		IdleStop: "30m",
		MaxRun:   2 * time.Hour,
		Env:      map[string]string{"FOO": "bar"},
	}
	applyPreparedResourceSizing(&a, prep)
	if a.CPUs != 4 || a.MemoryMax != 2<<30 || a.DiskMax != 10<<30 || a.IdleStop != "30m" || a.MaxRunSeconds != 7200 || a.Env["FOO"] != "bar" {
		t.Fatalf("unexpected sizing result: %+v", a)
	}
}

func TestToEnginePrepareMirrorNilCmdHonorsContextAndObserver(t *testing.T) {
	engHooks := defaultLocalSessionHooks().toEngine(nil)
	agent, ok := agents.Find("claude")
	if !ok {
		t.Fatal("claude agent missing")
	}
	h := client.Host{Name: "box", SSH: "dev@box"}
	settings := client.DefaultSettings()
	dir := t.TempDir()

	// 1. Cancelled ctx during PrepareMirror returns context.Canceled without panicking on cmd == nil.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := engHooks.PrepareMirror(cctx, nil, h, settings, agent, dir); !errors.Is(err, context.Canceled) {
		t.Fatalf("PrepareMirror(cancelled ctx, nil cmd) = %v, want context.Canceled", err)
	}

	// 2. Live PrepareMirror with nil cmd succeeds and StartSession respects cancelled startCtx.
	var steps []engine.Step
	obs := engine.FuncObserver{
		OnStep: func(s engine.Step) { steps = append(steps, s) },
	}
	plan, err := engHooks.PrepareMirror(context.Background(), obs, h, settings, agent, dir)
	if err != nil {
		t.Fatalf("PrepareMirror(live ctx, nil cmd): %v", err)
	}
	defer plan.CleanupPlan()

	sctx, scancel := context.WithCancel(context.Background())
	scancel()
	if _, err := plan.StartSession(sctx, nil, h, client.NewArgs{Agent: agent.Kind, Wall: api.LevelProcess}); !errors.Is(err, context.Canceled) {
		t.Fatalf("StartSession(cancelled startCtx) = %v, want context.Canceled", err)
	}

	// 3. Unwalled --continue refuses cleanly without panicking on cmd == nil.
	if _, err := plan.StartSession(context.Background(), nil, h, client.NewArgs{Agent: agent.Kind, Wall: api.LevelNone, Continue: true}); err == nil || !strings.Contains(err.Error(), "--continue needs a walled session") {
		t.Fatalf("StartSession(unwalled --continue, nil cmd) = %v, want continue_wall error", err)
	}
}
