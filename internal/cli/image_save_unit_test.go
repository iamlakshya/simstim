package cli

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

func TestRunImageSaveFailsClosedOnBrokenConfig(t *testing.T) {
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
	if err := os.WriteFile(isoStore.SettingsPath(), []byte("[broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := client.WithStore(context.Background(), isoStore)
	cmd := &cobra.Command{Use: "save"}
	cmd.SetContext(ctx)
	f := found{
		host: client.Host{Name: "box"},
		s: &client.Session{
			ID:    "s1",
			Name:  "setup-vm",
			Alive: true,
			State: api.StateIdle,
			Wall:  &api.WallInfo{Level: api.LevelMicroVM, Driver: "chv"},
		},
	}
	if err := runImageSave(ctx, cmd, f, "devtools", false, false, false); err == nil {
		t.Fatal("runImageSave succeeded on broken config.toml, want error")
	}
}
