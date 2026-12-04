package client

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

func TestForkEnforcesContextStoreSecretPolicy(t *testing.T) {
	// Default store permits the secret on box.
	defaultCfg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", defaultCfg)
	if err := os.MkdirAll(ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ConfigDir(), "config.toml"), []byte("[secrets.API_KEY]\non_hosts = [\"box\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Explicit context Store restricts API_KEY to "other-host" only.
	customCfg := t.TempDir()
	if err := os.WriteFile(filepath.Join(customCfg, "config.toml"), []byte("[secrets.API_KEY]\non_hosts = [\"other-host\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := NewStore(Roots{ConfigDir: customCfg, CacheDir: t.TempDir(), StateDir: t.TempDir()})
	ctx := WithStore(context.Background(), st)

	conn := &Conn{
		Host:     Host{Name: "box", Trusted: true},
		Features: []string{api.FeatureFork},
		err:      errors.New("must not reach Call when secret policy refuses"),
	}
	_, err := conn.Fork(ctx, ForkArgs{
		ID:      "abcd2345",
		Secrets: map[string]api.Secret{"API_KEY": "val"},
	})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "secret_not_here" {
		t.Fatalf("Fork with restricted context Store = %v, want secret_not_here", err)
	}
}

func TestStoreReleaseURLUsesContextEnv(t *testing.T) {
	envKey := brand.Env("RELEASES_URL")
	t.Setenv(envKey, "https://process-env.example.invalid/releases")

	st := NewStore(Roots{
		CacheDir: t.TempDir(),
		LookupEnv: func(k string) (string, bool) {
			if k == envKey {
				return "https://store-env.example.invalid/releases", true
			}
			return "", false
		},
	})
	if got := st.ReleaseURL(); got != "https://store-env.example.invalid/releases" {
		t.Fatalf("Store.ReleaseURL() = %q, want store-scoped mirror URL", got)
	}
	emptySt := NewStore(Roots{CacheDir: t.TempDir()})
	if got := emptySt.ReleaseURL(); strings.Contains(got, "process-env.example.invalid") {
		t.Fatalf("isolated Store leaked process env RELEASES_URL: %q", got)
	}
}

func TestSupportedEditorsReturnsDefensiveCopy(t *testing.T) {
	ed := SupportedEditors()
	if len(ed) != 3 {
		t.Fatalf("SupportedEditors() = %v, want 3 editors", ed)
	}
	ed[0] = "corrupted"
	if got := SupportedEditors(); got[0] != EditorCode {
		t.Fatalf("mutating SupportedEditors() affected subsequent calls: %v", got)
	}
}

func TestFixCommandsQuotePathsWithSpacesAndMetachars(t *testing.T) {
	base := t.TempDir()
	spaced := filepath.Join(base, "dir with spaces & $var")
	t.Setenv("XDG_CONFIG_HOME", spaced)
	sshDir := filepath.Join(ConfigDir(), "ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	orphan := filepath.Join(sshDir, "config-oldhost")
	if err := os.WriteFile(orphan, []byte("Host oldhost\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixes := DefaultStore().sshConfigFix()
	if len(fixes) != 1 {
		t.Fatalf("sshConfigFix() returned %d fixes, want 1", len(fixes))
	}
	wantCmd := "rm " + ShellQuote(orphan)
	if fixes[0].Command != wantCmd {
		t.Fatalf("sshConfigFix().Command = %q, want %q", fixes[0].Command, wantCmd)
	}
}

func TestCopyInRejectsBackslashAndHiddenUnicodeInGuestPath(t *testing.T) {
	home := t.TempDir()
	src := filepath.Join(home, "a.txt")
	for _, badGuest := range []string{`/mnt/sub\file`, "/mnt/sneaky\u202efile", `/mnt/../etc/passwd`} {
		_, err := ParseCopyInSpecs([]string{src + ":" + badGuest}, home)
		var ue *UserError
		if !errors.As(err, &ue) || ue.Code != "bad_value" {
			t.Fatalf("ParseCopyInSpecs(%q) = %v, want bad_value", badGuest, err)
		}
	}
}
