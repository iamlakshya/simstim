package client_test

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
		PresenceFile: `/tmp/100% ${USER}/$HOME "active"`,
	}
	raw, err := client.RenderSystemdUnit(cfg)
	if err != nil {
		t.Fatalf("RenderSystemdUnit: %v", err)
	}
	text := string(raw)
	for _, want := range []string{
		"[Unit]",
		"[Service]",
		`ExecStart="/home/me/my tools/` + brand.Name + `" "events" "--follow" "--notify" "--min-turn" "2m0s" "--presence-file" "/tmp/100%% $${USER}/$$HOME \"active\"" "box"`,
		"Restart=on-failure",
		"WantedBy=default.target",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("systemd unit missing %q:\n%s", want, text)
		}
	}
}

func TestRenderNotifyServicePreservesStoreSubprocessEnv(t *testing.T) {
	base := t.TempDir()
	wantRoots := client.Roots{
		ConfigDir:  filepath.Join(base, "custom-cfg"),
		StateDir:   filepath.Join(base, "state-parent", brand.Name),
		CacheDir:   filepath.Join(base, "custom-cache"),
		RuntimeDir: filepath.Join(base, "custom-run"),
		HomeDir:    filepath.Join(base, "custom-home"),
		LookupEnv: func(k string) (string, bool) {
			if k == "PATH" {
				return "/opt/custom/bin:/usr/bin", true
			}
			return "", false
		},
	}
	cfg := client.NotifyServiceConfig{
		Store:   client.NewStore(wantRoots),
		ExePath: "/usr/local/bin/" + brand.Name,
	}

	plist, err := client.RenderLaunchdPlist(cfg)
	if err != nil {
		t.Fatalf("RenderLaunchdPlist: %v", err)
	}
	plistText := string(plist)
	for _, want := range []string{
		"<key>" + brand.Env("CONFIG_DIR") + "</key>\n    <string>" + wantRoots.ConfigDir + "</string>",
		"<key>" + brand.Env("STATE_DIR") + "</key>\n    <string>" + wantRoots.StateDir + "</string>",
		"<key>XDG_STATE_HOME</key>\n    <string>" + filepath.Dir(wantRoots.StateDir) + "</string>",
		"<key>" + brand.Env("CACHE_DIR") + "</key>\n    <string>" + wantRoots.CacheDir + "</string>",
		"<key>" + brand.Env("RUNTIME_DIR") + "</key>\n    <string>" + wantRoots.RuntimeDir + "</string>",
		"<key>HOME</key>\n    <string>" + wantRoots.HomeDir + "</string>",
		"<key>PATH</key>\n    <string>/opt/custom/bin:/usr/bin</string>",
	} {
		if !strings.Contains(plistText, want) {
			t.Errorf("plist missing %q:\n%s", want, plistText)
		}
	}

	unit, err := client.RenderSystemdUnit(cfg)
	if err != nil {
		t.Fatalf("RenderSystemdUnit: %v", err)
	}
	wantSystemdEnv := func(k, v string) string {
		esc := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`).Replace(k + "=" + v)
		return `Environment="` + esc + `"`
	}
	unitText := string(unit)
	for _, want := range []string{
		wantSystemdEnv(brand.Env("CONFIG_DIR"), wantRoots.ConfigDir),
		wantSystemdEnv(brand.Env("STATE_DIR"), wantRoots.StateDir),
		wantSystemdEnv("XDG_STATE_HOME", filepath.Dir(wantRoots.StateDir)),
		wantSystemdEnv(brand.Env("CACHE_DIR"), wantRoots.CacheDir),
		wantSystemdEnv(brand.Env("RUNTIME_DIR"), wantRoots.RuntimeDir),
		wantSystemdEnv("HOME", wantRoots.HomeDir),
		wantSystemdEnv("PATH", "/opt/custom/bin:/usr/bin"),
	} {
		if !strings.Contains(unitText, want) {
			t.Errorf("systemd unit missing %q:\n%s", want, unitText)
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

	// Leading-dash Target is rejected so it can never be parsed as a flag.
	_, err = client.RenderSystemdUnit(client.NotifyServiceConfig{
		ExePath: "/usr/local/bin/" + brand.Name,
		Target:  "--evil",
	})
	if !errors.As(err, &ue) || ue.Code != "bad_address" || ue.Hint == "" {
		t.Fatalf("leading-dash target err = %v, want bad_address with hint", err)
	}
}

func TestNotifyServiceUsesContextualStore(t *testing.T) {
	home := t.TempDir()
	xdgCfg := filepath.Join(home, "xdg-cfg")
	stateDir := filepath.Join(home, "state")
	st := client.NewStore(client.Roots{
		HomeDir:   home,
		ConfigDir: filepath.Join(home, "app-cfg"),
		StateDir:  stateDir,
		LookupEnv: func(k string) (string, bool) {
			if k == "XDG_CONFIG_HOME" {
				return xdgCfg, true
			}
			return "", false
		},
	})
	ctx := client.WithStore(t.Context(), st)

	for _, goos := range []string{"linux", "darwin"} {
		t.Run(goos, func(t *testing.T) {
			cfg := client.NotifyServiceConfig{
				ExePath: "/usr/local/bin/" + brand.Name,
				GOOS:    goos,
				UID:     501,
				Run:     func(context.Context, string, ...string) ([]byte, error) { return nil, nil },
			}
			res, err := client.InstallNotifyService(ctx, cfg)
			if err != nil {
				t.Fatalf("InstallNotifyService(%s): %v", goos, err)
			}
			wantPrefix := xdgCfg
			if goos == "darwin" {
				wantPrefix = home
			}
			if !strings.HasPrefix(res.Path, wantPrefix) {
				t.Fatalf("installed path = %q, want under contextual store prefix %q", res.Path, wantPrefix)
			}
			ures, err := client.UninstallNotifyService(ctx, cfg)
			if err != nil || !ures.Removed || ures.Path != res.Path {
				t.Fatalf("UninstallNotifyService(%s) = (%+v, %v), want Removed=true path=%q", goos, ures, err, res.Path)
			}
		})
	}
}

func TestNotifyServicePreservesContextCanceled(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		t.Run(goos, func(t *testing.T) {
			root := t.TempDir()
			baseCfg := client.NotifyServiceConfig{
				ExePath:   "/usr/local/bin/" + brand.Name,
				HomeDir:   root,
				ConfigDir: filepath.Join(root, ".config"),
				StateDir:  filepath.Join(root, ".state"),
				UID:       501,
				GOOS:      goos,
			}

			// Cancel during install's manager call (after service file was written).
			ictx, icancel := context.WithCancel(t.Context())
			icfg := baseCfg
			icfg.Run = func(_ context.Context, name string, args ...string) ([]byte, error) {
				if goos == "darwin" && len(args) > 0 && args[0] == "bootout" {
					return nil, nil
				}
				icancel()
				return nil, context.Canceled
			}
			_, err := client.InstallNotifyService(ictx, icfg)
			var ue *client.UserError
			if !errors.Is(err, context.Canceled) || !errors.As(err, &ue) || ue.Kind != client.KindCancelled {
				t.Fatalf("cancelled install err = %#v, want KindCancelled wrapping context.Canceled", err)
			}
			if strings.Contains(strings.ToLower(ue.Msg), "nothing was changed") {
				t.Fatalf("post-write install cancel message %q falsely claimed nothing was changed", ue.Msg)
			}

			// Cancel during uninstall's stop command.
			uctx, ucancel := context.WithCancel(t.Context())
			ucfg := baseCfg
			ucfg.Run = func(context.Context, string, ...string) ([]byte, error) {
				ucancel()
				return nil, context.Canceled
			}
			_, err = client.UninstallNotifyService(uctx, ucfg)
			if !errors.Is(err, context.Canceled) || !errors.As(err, &ue) || ue.Kind != client.KindCancelled {
				t.Fatalf("cancelled uninstall err = %#v, want KindCancelled wrapping context.Canceled", err)
			}
		})
	}
}

func TestNotifyServiceSerializesConcurrentInstallAndUninstall(t *testing.T) {
	root := t.TempDir()
	var (
		mu       sync.Mutex
		inFlight int
		overlap  bool
	)
	run := func(context.Context, string, ...string) ([]byte, error) {
		mu.Lock()
		inFlight++
		if inFlight > 1 {
			overlap = true
		}
		mu.Unlock()
		time.Sleep(50 * time.Millisecond)
		mu.Lock()
		inFlight--
		mu.Unlock()
		return nil, nil
	}
	cfg := client.NotifyServiceConfig{
		ExePath:   "/usr/local/bin/" + brand.Name,
		HomeDir:   root,
		ConfigDir: filepath.Join(root, ".config"),
		StateDir:  filepath.Join(root, ".state"),
		GOOS:      "linux",
		Run:       run,
	}

	var wg sync.WaitGroup
	errs := make([]error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, errs[0] = client.InstallNotifyService(t.Context(), cfg)
	}()
	go func() {
		defer wg.Done()
		_, errs[1] = client.UninstallNotifyService(t.Context(), cfg)
	}()
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("goroutine %d failed: %v", i, err)
		}
	}
	if overlap {
		t.Fatal("concurrent InstallNotifyService and UninstallNotifyService overlapped across service manager calls")
	}
}
