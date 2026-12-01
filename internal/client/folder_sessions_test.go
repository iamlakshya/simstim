package client

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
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

func TestFolderSessionConcurrentUpdatesAndCorruptPreservation(t *testing.T) {
	base := t.TempDir()
	t.Setenv("XDG_STATE_HOME", base)

	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		dir := filepath.Join(base, fmt.Sprintf("proj-%02d", i))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func(i int, dir string) {
			defer wg.Done()
			errs <- RememberFolderSession(FolderSession{
				Folder:    dir,
				Agent:     "claude",
				Host:      "box",
				SessionID: fmt.Sprintf("sess%04d", i),
			})
		}(i, dir)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent RememberFolderSession: %v", err)
		}
	}
	for i := range n {
		dir := filepath.Join(base, fmt.Sprintf("proj-%02d", i))
		got, ok := LookupFolderSession(dir, "claude", "box")
		if !ok || got.SessionID != fmt.Sprintf("sess%04d", i) {
			t.Fatalf("lost concurrent folder mapping %d: got=%+v ok=%v", i, got, ok)
		}
	}

	// Corrupt JSON must not be silently wiped by a subsequent RememberFolderSession.
	corrupt := []byte("{broken json")
	p := folderSessionsPath()
	if err := os.WriteFile(p, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RememberFolderSession(FolderSession{
		Folder:    filepath.Join(base, "proj-00"),
		Agent:     "claude",
		Host:      "box",
		SessionID: "new00001",
	}); err == nil {
		t.Fatal("RememberFolderSession succeeded on corrupt folder-sessions.json, want error")
	}
	gotRaw, err := os.ReadFile(p)
	if err != nil || string(gotRaw) != string(corrupt) {
		t.Fatalf("corrupt folder-sessions.json was modified: %q, %v", gotRaw, err)
	}
}
