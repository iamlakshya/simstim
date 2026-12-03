package client_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/filelock"
)

func TestLocalAttachRegisterReleaseAndStaleCleanup(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())

	if client.IsLocallyAttached("box", "abcd2345") {
		t.Fatal("expected unattached session to return false")
	}

	relA := client.RegisterLocalAttach("box", "abcd2345")
	relB := client.RegisterLocalAttach("box", "efgh6789")
	defer relB()

	if !client.IsLocallyAttached("box", "abcd2345") {
		t.Fatal("expected active attached session abcd2345 to return true")
	}
	if !client.IsLocallyAttached("box", "efgh6789") {
		t.Fatal("expected second active attached session efgh6789 to return true")
	}
	if client.IsLocallyAttached("other", "abcd2345") {
		t.Fatal("wrong host matched attached session")
	}

	relA()
	if client.IsLocallyAttached("box", "abcd2345") {
		t.Fatal("released session still reported attached")
	}
	if !client.IsLocallyAttached("box", "efgh6789") {
		t.Fatal("releasing abcd2345 affected sibling session efgh6789")
	}

	// Simulate an unlocked stale marker left behind by a SIGKILL'd attach.
	stalePath := filepath.Join(client.StateDir(), "attached", "999999-stale.json")
	if err := os.WriteFile(stalePath, []byte(`{"host":"box","session":"dead2345","pid":999999}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if client.IsLocallyAttached("box", "dead2345") {
		t.Fatal("unlocked stale marker reported as attached")
	}
	if _, err := os.Stat(stalePath); !os.IsNotExist(err) {
		t.Fatalf("stale marker was not cleaned up (stat err=%v)", err)
	}
}

func TestPresenceFileResolutionAndActivity(t *testing.T) {
	dir := t.TempDir()
	claudeFile := filepath.Join(dir, "claude.present")
	brandFile := filepath.Join(dir, "brand.present")

	t.Setenv(brand.Env("PRESENCE_FILE"), "")
	t.Setenv("CLAUDE_CLIENT_PRESENCE_FILE", claudeFile)
	if got := client.DefaultPresenceFile(); got != claudeFile {
		t.Fatalf("DefaultPresenceFile() = %q, want %q", got, claudeFile)
	}

	t.Setenv(brand.Env("PRESENCE_FILE"), brandFile)
	if got := client.DefaultPresenceFile(); got != brandFile {
		t.Fatalf("DefaultPresenceFile() with brand env = %q, want %q", got, brandFile)
	}

	if client.PresenceFileActive(brandFile) {
		t.Fatal("missing presence file reported active")
	}
	if err := os.WriteFile(brandFile, []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !client.PresenceFileActive(brandFile) {
		t.Fatal("existing presence file reported inactive")
	}
	if err := os.Remove(brandFile); err != nil {
		t.Fatal(err)
	}
	if client.PresenceFileActive(brandFile) {
		t.Fatal("removed presence file reported active")
	}
}

func TestAttachPresenceSharedLockAndStoreIsolation(t *testing.T) {
	defHome := t.TempDir()
	defCfg := t.TempDir()
	defState := t.TempDir()
	t.Setenv("HOME", defHome)
	t.Setenv("XDG_CONFIG_HOME", defCfg)
	t.Setenv("XDG_STATE_HOME", defState)
	t.Setenv(brand.Env("PRESENCE_FILE"), "/process/env/presence")

	isoHome := t.TempDir()
	isoCfg := t.TempDir()
	isoState := t.TempDir()
	iso := client.NewStore(client.Roots{
		HomeDir:   isoHome,
		ConfigDir: isoCfg,
		StateDir:  isoState,
		CacheDir:  t.TempDir(),
		LookupEnv: func(k string) (string, bool) {
			if k == brand.Env("PRESENCE_FILE") {
				return "/isolated/presence", true
			}
			return "", false
		},
	})

	// 1. DefaultPresenceFile reads Store.Roots().LookupEnv, not process env.
	if got := iso.DefaultPresenceFile(); got != "/isolated/presence" {
		t.Fatalf("iso.DefaultPresenceFile() = %q, want /isolated/presence", got)
	}
	emptyStore := client.NewStore(client.Roots{StateDir: t.TempDir()})
	if got := emptyStore.DefaultPresenceFile(); got != "" {
		t.Fatalf("emptyStore.DefaultPresenceFile() = %q, want empty", got)
	}

	// 2. RegisterLocalAttach is Store-scoped and holds a shared lock (allowing
	// concurrent shared readers on Windows while blocking exclusive stale probes).
	rel := iso.RegisterLocalAttach("box", "iso12345")
	defer rel()
	if !iso.IsLocallyAttached("box", "iso12345") {
		t.Fatal("iso.IsLocallyAttached = false, want true")
	}
	if client.IsLocallyAttached("box", "iso12345") {
		t.Fatal("DefaultStore saw isolated Store's attach marker")
	}
	entries, err := os.ReadDir(filepath.Join(isoState, "attached"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("attached entries = %v (err=%v), want 1 marker", entries, err)
	}
	markerPath := filepath.Join(isoState, "attached", entries[0].Name())
	f, err := os.OpenFile(markerPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if exOK, exErr := filelock.TryLockFile(f, true); exErr != nil || exOK {
		t.Fatalf("exclusive lock on active marker = (%v, %v), want (false, nil)", exOK, exErr)
	}
	if shOK, shErr := filelock.TryLockFile(f, false); shErr != nil || !shOK {
		t.Fatalf("shared lock on active marker = (%v, %v), want (true, nil)", shOK, shErr)
	}
	_ = filelock.UnlockFile(f)
	_ = f.Close()
	rel()
	if iso.IsLocallyAttached("box", "iso12345") {
		t.Fatal("iso.IsLocallyAttached remained true after release")
	}

	// 3. SSHClickURL respects Store carried in ctx and does not write to DefaultStore.
	if err := os.MkdirAll(filepath.Join(isoHome, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	sshCfg := "Host clickbox\n  HostName 203.0.113.10\n  User alice\n  Port 2222\n"
	if err := os.WriteFile(filepath.Join(isoHome, ".ssh", "config"), []byte(sshCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := client.WithStore(context.Background(), iso)
	gotURL := client.SSHClickURL(ctx, client.Host{Name: "clickbox", SSH: "clickbox"})
	if gotURL != "ssh://alice@203.0.113.10:2222" {
		t.Fatalf("SSHClickURL(WithStore) = %q, want ssh://alice@203.0.113.10:2222", gotURL)
	}
	if _, err := os.Stat(client.DefaultStore().WrapperConfigPath(client.Host{Name: "clickbox"})); !os.IsNotExist(err) {
		t.Fatalf("SSHClickURL leaked generated SSH config into DefaultStore (stat err=%v)", err)
	}
	if _, err := os.Stat(iso.WrapperConfigPath(client.Host{Name: "clickbox"})); err != nil {
		t.Fatalf("SSHClickURL did not write generated SSH config into isolated Store: %v", err)
	}
}
