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

	if _, ok, err := LookupFolderSession(realDir, "claude", "box"); err != nil || ok {
		t.Fatalf("expected no mapping before RememberFolderSession: ok=%v err=%v", ok, err)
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
	got, ok, err := LookupFolderSession(realDir, "claude", "box")
	if err != nil || !ok || got.SessionID != "abcd2345" || got.Name != "repo-real" {
		t.Fatalf("LookupFolderSession = %+v, %v, %v; want abcd2345", got, ok, err)
	}

	// Another agent or host in the same folder gets its own slot.
	if _, ok, err := LookupFolderSession(realDir, "codex", "box"); err != nil || ok {
		t.Fatalf("codex unexpectedly matched claude's mapping: ok=%v err=%v", ok, err)
	}
	if _, ok, err := LookupFolderSession(realDir, "claude", "other"); err != nil || ok {
		t.Fatalf("other host unexpectedly matched box's mapping: ok=%v err=%v", ok, err)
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
	if got, ok, err := LookupFolderSession(linkDir, "claude", "box"); err != nil || !ok || got.SessionID != "ijkl2345" {
		t.Fatalf("after update = %+v, %v, %v; want ijkl2345", got, ok, err)
	}
	if got, ok, err := LookupFolderSession(realDir, "codex", "box"); err != nil || !ok || got.SessionID != "efgh6789" {
		t.Fatalf("codex mapping disturbed: %+v, %v, %v", got, ok, err)
	}

	// ForgetFolderSessionsByID clears only entries pointing to that session.
	if err := ForgetFolderSessionsByID("box", "ijkl2345"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := LookupFolderSession(realDir, "claude", "box"); err != nil || ok {
		t.Fatalf("claude mapping survived ForgetFolderSessionsByID: ok=%v err=%v", ok, err)
	}
	if _, ok, err := LookupFolderSession(realDir, "codex", "box"); err != nil || !ok {
		t.Fatalf("codex mapping was removed by unrelated ForgetFolderSessionsByID: ok=%v err=%v", ok, err)
	}

	// ForgetFolderSession clears by tuple.
	if err := ForgetFolderSession(linkDir, "codex", "box"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := LookupFolderSession(realDir, "codex", "box"); err != nil || ok {
		t.Fatalf("codex mapping survived ForgetFolderSession: ok=%v err=%v", ok, err)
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
		got, ok, err := LookupFolderSession(dir, "claude", "box")
		if err != nil || !ok || got.SessionID != fmt.Sprintf("sess%04d", i) {
			t.Fatalf("lost concurrent folder mapping %d: got=%+v ok=%v err=%v", i, got, ok, err)
		}
	}

	// Corrupt JSON must fail closed on lookup and must not be silently wiped by RememberFolderSession.
	corrupt := []byte("{broken json")
	p := folderSessionsPath()
	if err := os.WriteFile(p, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LookupFolderSession(filepath.Join(base, "proj-00"), "claude", "box"); err == nil {
		t.Fatal("LookupFolderSession succeeded on corrupt folder-sessions.json, want error")
	}
	if _, _, _, err := LookupFolderSessionAnyHost(filepath.Join(base, "proj-00"), "claude", []Host{{Name: "box"}}); err == nil {
		t.Fatal("LookupFolderSessionAnyHost succeeded on corrupt folder-sessions.json, want error")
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
