package cli

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

func TestOfferPullOnDetachStrictSettingsAndHostPullMax(t *testing.T) {
	isoRoot := t.TempDir()
	isoStore := client.NewStore(client.Roots{
		ConfigDir:  filepath.Join(isoRoot, "config"),
		CacheDir:   filepath.Join(isoRoot, "cache"),
		StateDir:   filepath.Join(isoRoot, "state"),
		HomeDir:    filepath.Join(isoRoot, "home"),
		RuntimeDir: filepath.Join(isoRoot, "run"),
	})
	if err := os.MkdirAll(isoStore.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	// 1. Broken config.toml fails closed instead of silently using empty settings.
	if err := os.WriteFile(isoStore.SettingsPath(), []byte("[broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := client.WithStore(context.Background(), isoStore)
	err := offerPullOnDetach(ctx, nil, localAttachOutcome{
		Host:    client.Host{Name: "box"},
		Session: client.Session{ID: "s1", Name: "auth-fix"},
		Agent:   agents.Agent{Kind: "claude"},
	})
	if err == nil {
		t.Fatal("offerPullOnDetach succeeded on broken config.toml, want error")
	}

	// 2. Host [hosts.<h>.sandbox] pull_max overrides global sandbox.pull_max.
	if err := os.WriteFile(isoStore.SettingsPath(), []byte("[sandbox]\npull_max = \"256M\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	repo := t.TempDir()
	if out, gerr := exec.Command("git", "init", repo).CombinedOutput(); gerr != nil {
		t.Fatalf("git init: %v\n%s", gerr, out)
	}
	origStage := stageLocalPullBundle
	t.Cleanup(func() { stageLocalPullBundle = origStage })
	var gotMax int64
	stageLocalPullBundle = func(_ context.Context, _ client.Host, _ *client.Session, opt client.PullBundleOptions) (client.PullBundleResult, error) {
		gotMax = opt.MaxBytes
		return client.PullBundleResult{NothingNew: true}, nil
	}
	var errBuf bytes.Buffer
	cmd := &cobra.Command{Use: "run"}
	attachIO(cmd, &IOStreams{ErrOut: &errBuf})
	cmd.SetContext(ctx)

	out := localAttachOutcome{
		Host: client.Host{
			Name:    "box",
			Sandbox: &client.HostSandbox{PullMax: "1G"},
		},
		Session:   client.Session{ID: "s1", Name: "auth-fix"},
		LaptopDir: repo,
		Agent:     agents.Agent{Kind: "claude"},
		PullMode:  api.PullModeAuto,
	}
	if err := offerPullOnDetach(ctx, cmd, out); err != nil {
		t.Fatalf("offerPullOnDetach: %v", err)
	}
	if gotMax != 1<<30 {
		t.Fatalf("stage PullBundleOptions.MaxBytes = %d, want host override %d (1G)", gotMax, int64(1<<30))
	}
}
