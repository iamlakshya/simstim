package client_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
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
