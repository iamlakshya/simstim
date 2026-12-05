package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/image"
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

	// Valid config.toml but unconfigured session secret must also fail closed before SaveImage.
	if err := os.WriteFile(isoStore.SettingsPath(), []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	f.s.Secrets = []string{"UNCONFIGURED_SECRET"}
	err := runImageSave(ctx, cmd, f, "devtools", false, false, false)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "image_secret_missing" || ue.Kind != client.KindRefused {
		t.Fatalf("runImageSave missing secret = %+v, want image_secret_missing KindRefused", err)
	}

	// Host trust and on_hosts restrictions must be enforced before running any
	// secret command or contacting f.conn.
	ranFile := filepath.Join(isoRoot, "secret-ran")
	runCmd := strconv.Quote("touch " + client.ShellQuote(ranFile) + " && printf tok")
	cfg := "[secrets.SHARED_KEY]\nrun = " + runCmd + "\n" +
		"[secrets.OTHER_ONLY]\nrun = " + runCmd + "\non_hosts = [\"other\"]\n"
	if err := os.WriteFile(isoStore.SettingsPath(), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	f.host.Trusted = false
	f.s.Secrets = []string{"SHARED_KEY"}
	ue = nil
	err = runImageSave(ctx, cmd, f, "devtools", false, false, false)
	if !errors.As(err, &ue) || ue.Code != "grant_refused" || ue.Kind != client.KindRefused {
		t.Fatalf("runImageSave untrusted host = %+v, want grant_refused KindRefused", err)
	}
	f.host.Trusted = true
	f.s.Secrets = []string{"OTHER_ONLY"}
	ue = nil
	err = runImageSave(ctx, cmd, f, "devtools", false, false, false)
	if !errors.As(err, &ue) || ue.Code != "secret_not_here" || ue.Kind != client.KindRefused {
		t.Fatalf("runImageSave on_hosts mismatch = %+v, want secret_not_here KindRefused", err)
	}
	if _, statErr := os.Stat(ranFile); !os.IsNotExist(statErr) {
		t.Fatalf("secret command ran despite host grant refusal (stat err=%v)", statErr)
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
			if tc.wantCode == "sandbox_stopped" {
				wantHint := brand.Name + " resume box/" + tc.session.ID
				if ue.Hint != wantHint {
					t.Fatalf("stopped hint = %q, want %q (by ID, not name)", ue.Hint, wantHint)
				}
			}
		})
	}

	// Control characters and spaces in target use single-arg CommandTarget by ID.
	secErr := enrichImageSaveError(&client.UserError{Code: image.CodeSecret, Msg: "secret found"}, "my box", "k2\x1b[31mm4")
	var ue *client.UserError
	if !errors.As(secErr, &ue) {
		t.Fatalf("enrichImageSaveError = %T", secErr)
	}
	wantTarget := client.CommandTarget("my box", "k2\x1b[31mm4")
	if !strings.Contains(ue.Hint, brand.Name+" shell "+wantTarget) || strings.Contains(ue.Hint, "\x1b") {
		t.Fatalf("secret hint = %q, want clean CommandTarget %q", ue.Hint, wantTarget)
	}
}
