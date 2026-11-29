package client_test

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

func TestRenderLaunchdPlistValidXMLAndArgs(t *testing.T) {
	cfg := client.NotifyServiceConfig{
		ExePath:      `/Applications/My & Tools/` + brand.Name,
		Target:       "my-vps",
		MinTurn:      30 * time.Second,
		MinTurnSet:   true,
		PresenceFile: `/tmp/my <presence> file`,
		StateDir:     `/tmp/state`,
		PathEnv:      `/opt/homebrew/bin:/usr/bin:/bin`,
	}
	raw, err := client.RenderLaunchdPlist(cfg)
	if err != nil {
		t.Fatalf("RenderLaunchdPlist: %v", err)
	}
	dec := xml.NewDecoder(bytes.NewReader(raw))
	for {
		if _, err := dec.Token(); err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatalf("invalid plist XML: %v\n%s", err, raw)
		}
	}
	text := string(raw)
	for _, want := range []string{
		client.NotifyServiceLabel("darwin"),
		"My &amp; Tools",
		"&lt;presence&gt;",
		"<string>--follow</string>",
		"<string>--notify</string>",
		"<string>--min-turn</string>",
		"<string>30s</string>",
		"<string>my-vps</string>",
		"<key>RunAtLoad</key>",
		"<key>KeepAlive</key>",
		"/opt/homebrew/bin:/usr/bin:/bin",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("plist missing %q:\n%s", want, text)
		}
	}
}

func TestRenderSystemdUnitQuotingAndFlags(t *testing.T) {
	cfg := client.NotifyServiceConfig{
		ExePath:      `/home/me/my tools/` + brand.Name,
		Target:       "box",
		MinTurn:      2 * time.Minute,
		MinTurnSet:   true,
		PresenceFile: `/tmp/100% "active"`,
	}
	raw, err := client.RenderSystemdUnit(cfg)
	if err != nil {
		t.Fatalf("RenderSystemdUnit: %v", err)
	}
	text := string(raw)
	for _, want := range []string{
		"[Unit]",
		"[Service]",
		`ExecStart="/home/me/my tools/` + brand.Name + `" "events" "--follow" "--notify" "--min-turn" "2m0s" "--presence-file" "/tmp/100%% \"active\"" "box"`,
		"Restart=on-failure",
		"WantedBy=default.target",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("systemd unit missing %q:\n%s", want, text)
		}
	}
}

func TestInstallAndUninstallNotifyServiceDarwinAndLinux(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		t.Run(goos, func(t *testing.T) {
			root := t.TempDir()
			var cmds []string
			cfg := client.NotifyServiceConfig{
				ExePath:   "/usr/local/bin/" + brand.Name,
				HomeDir:   root,
				ConfigDir: filepath.Join(root, ".config"),
				StateDir:  filepath.Join(root, ".state"),
				UID:       501,
				GOOS:      goos,
				Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
					cmds = append(cmds, name+" "+strings.Join(args, " "))
					return nil, nil
				},
			}

			res, err := client.InstallNotifyService(context.Background(), cfg)
			if err != nil {
				t.Fatalf("InstallNotifyService(%s): %v", goos, err)
			}
			if _, err := os.Stat(res.Path); err != nil {
				t.Fatalf("installed service file missing at %s: %v", res.Path, err)
			}
			if goos == "darwin" && (res.Manager != "launchd" || !strings.Contains(strings.Join(cmds, "\n"), "launchctl bootstrap gui/501")) {
				t.Fatalf("darwin install = %+v cmds=%q", res, cmds)
			}
			if goos == "linux" && (res.Manager != "systemd" || !strings.Contains(strings.Join(cmds, "\n"), "systemctl --user enable --now "+client.NotifyServiceLabel("linux"))) {
				t.Fatalf("linux install = %+v cmds=%q", res, cmds)
			}

			cmds = nil
			ures, err := client.UninstallNotifyService(context.Background(), cfg)
			if err != nil {
				t.Fatalf("UninstallNotifyService(%s): %v", goos, err)
			}
			if !ures.Removed {
				t.Fatalf("expected Removed=true, got %+v", ures)
			}
			if _, err := os.Stat(res.Path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("service file still exists after uninstall: %v", err)
			}

			// Second uninstall is clean and reports Removed=false.
			ures2, err := client.UninstallNotifyService(context.Background(), cfg)
			if err != nil || ures2.Removed {
				t.Fatalf("second uninstall = %+v, err=%v", ures2, err)
			}
		})
	}

	// Failing service manager returns actionable UserError with hint.
	root := t.TempDir()
	_, err := client.InstallNotifyService(context.Background(), client.NotifyServiceConfig{
		ExePath:   "/usr/local/bin/" + brand.Name,
		HomeDir:   root,
		ConfigDir: filepath.Join(root, ".config"),
		GOOS:      "linux",
		Run: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return []byte("Failed to connect to bus"), errors.New("exit status 1")
		},
	})
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "service_enable_failed" || ue.Hint == "" {
		t.Fatalf("failed enable err = %v, want service_enable_failed with hint", err)
	}

	// Unsupported OS returns unsupported_os UserError with hint.
	_, err = client.InstallNotifyService(context.Background(), client.NotifyServiceConfig{GOOS: "windows"})
	if !errors.As(err, &ue) || ue.Code != "unsupported_os" || ue.Hint == "" {
		t.Fatalf("windows install err = %v, want unsupported_os with hint", err)
	}
}
