package cli

import (
	"context"
	"errors"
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

func TestCheckSessionReadyForImageSaveAllowsExitedLiveMicroVM(t *testing.T) {
	vmWall := &api.WallInfo{Level: api.LevelMicroVM, Driver: "chv"}
	cases := []struct {
		name     string
		session  client.Session
		wantCode string
	}{
		{
			name:    "live microvm with exited agent is saveable",
			session: client.Session{ID: "k2m4", Name: "setup", Alive: true, State: api.StateExited, Wall: vmWall},
		},
		{
			name:    "live microvm with idle agent is saveable",
			session: client.Session{ID: "k2m4", Name: "setup", Alive: true, State: api.StateIdle, Wall: vmWall},
		},
		{
			name:     "stopped microvm is rejected",
			session:  client.Session{ID: "k2m4", Name: "setup", Alive: true, State: api.StateStopped, Wall: vmWall},
			wantCode: "sandbox_stopped",
		},
		{
			name:     "lost microvm is rejected",
			session:  client.Session{ID: "k2m4", Name: "setup", Alive: true, State: api.StateLost, Wall: vmWall},
			wantCode: "sandbox_stopped",
		},
		{
			name:     "dead microvm is rejected",
			session:  client.Session{ID: "k2m4", Name: "setup", Alive: false, State: api.StateExited, Wall: vmWall},
			wantCode: "sandbox_stopped",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkSessionReadyForImageSave("box", tc.session)
			if tc.wantCode == "" {
				if err != nil {
					t.Fatalf("checkSessionReadyForImageSave = %v, want nil", err)
				}
				return
			}
			var ue *client.UserError
			if !errors.As(err, &ue) || ue.Code != tc.wantCode {
				t.Fatalf("checkSessionReadyForImageSave = %v, want UserError code %q", err, tc.wantCode)
			}
		})
	}
}
