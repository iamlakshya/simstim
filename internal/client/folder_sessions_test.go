package client

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFolderSessionMappingRoundTrip(t *testing.T) {
	base := t.TempDir()
	t.Setenv("XDG_STATE_HOME", base)

	realDir := filepath.Join(base, "repo-real")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(base, "repo-link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}

	if _, ok := LookupFolderSession(realDir, "claude", "box"); ok {
		t.Fatal("expected no mapping before RememberFolderSession")
	}

	// Save through the symlink and look up through the real path.
	if err := RememberFolderSession(FolderSession{
		Folder:    linkDir,
		Agent:     "claude",
		Host:      "box",
		SessionID: "abcd2345",
		Name:      "repo-real",
	}); err != nil {
		t.Fatal(err)
	}
	got, ok := LookupFolderSession(realDir, "claude", "box")
	if !ok || got.SessionID != "abcd2345" || got.Name != "repo-real" {
		t.Fatalf("LookupFolderSession = %+v, %v; want abcd2345", got, ok)
	}

	// Another agent or host in the same folder gets its own slot.
	if _, ok := LookupFolderSession(realDir, "codex", "box"); ok {
		t.Fatal("codex unexpectedly matched claude's mapping")
	}
	if _, ok := LookupFolderSession(realDir, "claude", "other"); ok {
		t.Fatal("other host unexpectedly matched box's mapping")
	}
	if err := RememberFolderSession(FolderSession{
		Folder:    realDir,
		Agent:     "codex",
		Host:      "box",
		SessionID: "efgh6789",
		Name:      "repo-real",
	}); err != nil {
		t.Fatal(err)
	}

	// Updating the same (folder, agent, host) replaces the session ID.
	if err := RememberFolderSession(FolderSession{
		Folder:    realDir,
		Agent:     "claude",
		Host:      "box",
		SessionID: "ijkl2345",
		Name:      "repo-real",
	}); err != nil {
		t.Fatal(err)
	}
	if got, ok := LookupFolderSession(linkDir, "claude", "box"); !ok || got.SessionID != "ijkl2345" {
		t.Fatalf("after update = %+v, %v; want ijkl2345", got, ok)
	}
	if got, ok := LookupFolderSession(realDir, "codex", "box"); !ok || got.SessionID != "efgh6789" {
		t.Fatalf("codex mapping disturbed: %+v, %v", got, ok)
	}

	// ForgetFolderSessionsByID clears only entries pointing to that session.
	if err := ForgetFolderSessionsByID("box", "ijkl2345"); err != nil {
		t.Fatal(err)
	}
	if _, ok := LookupFolderSession(realDir, "claude", "box"); ok {
		t.Fatal("claude mapping survived ForgetFolderSessionsByID")
	}
	if _, ok := LookupFolderSession(realDir, "codex", "box"); !ok {
		t.Fatal("codex mapping was removed by unrelated ForgetFolderSessionsByID")
	}

	// ForgetFolderSession clears by tuple.
	if err := ForgetFolderSession(linkDir, "codex", "box"); err != nil {
		t.Fatal(err)
	}
	if _, ok := LookupFolderSession(realDir, "codex", "box"); ok {
		t.Fatal("codex mapping survived ForgetFolderSession")
	}
}
