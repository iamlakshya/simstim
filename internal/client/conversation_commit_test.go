package client

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
)

func TestProbeConversationUnchangedNewerMtimeSkipsPromptLoop(t *testing.T) {
	laptopHome := t.TempDir()
	remoteRoot := t.TempDir()
	project := filepath.Join(t.TempDir(), "mtime-app")
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	canonProject := CanonicalFolder(project)
	slug := agents.ConversationSlug(canonProject)

	localDir := filepath.Join(laptopHome, ".claude", "projects", slug)
	remoteHome := filepath.Join(remoteRoot, "guest-home")
	remoteDir := filepath.Join(remoteHome, ".claude", "projects", slug)
	if err := os.MkdirAll(localDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(remoteDir, 0o700); err != nil {
		t.Fatal(err)
	}

	localFile := filepath.Join(localDir, "same.jsonl")
	remoteFile := filepath.Join(remoteDir, "same.jsonl")
	if err := os.WriteFile(localFile, []byte(`{"turn":1}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(remoteFile, []byte(`{"turn":1}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Remote copy has a newer mtime (as happens when copied into the sandbox)
	// but identical bytes: probe must report NewFiles=0 so re-detaching does
	// not keep prompting to pull unchanged files.
	baseTime := time.Now().Truncate(time.Second)
	if err := os.Chtimes(localFile, baseTime, baseTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(remoteFile, baseTime.Add(15*time.Second), baseTime.Add(15*time.Second)); err != nil {
		t.Fatal(err)
	}

	sc := newTestSFTP(t, remoteRoot)
	sess := &Session{
		ID:    "mtim2345",
		Name:  "mtime-app",
		Agent: "claude",
		Cwd:   canonProject,
		Wall: &api.WallInfo{
			Level:          api.LevelProcess,
			GuestHome:      testSFTPPath(remoteHome),
			WorkspaceGuest: canonProject,
		},
	}

	probe, err := ProbeSessionConversationOn(sc, sess, canonProject, laptopHome)
	if err != nil {
		t.Fatalf("ProbeSessionConversationOn unchanged newer mtime: %v", err)
	}
	if probe.TotalFiles != 1 || probe.NewFiles != 0 {
		t.Fatalf("probe (identical bytes, newer mtime) = %+v, want TotalFiles=1 NewFiles=0", probe)
	}

	// Same byte length, different content, newer mtime -> must be reported as updated.
	if err := os.WriteFile(remoteFile, []byte(`{"turn":2}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(remoteFile, baseTime.Add(30*time.Second), baseTime.Add(30*time.Second)); err != nil {
		t.Fatal(err)
	}
	probe2, err := ProbeSessionConversationOn(sc, sess, canonProject, laptopHome)
	if err != nil {
		t.Fatalf("ProbeSessionConversationOn modified same size: %v", err)
	}
	if probe2.TotalFiles != 1 || probe2.NewFiles != 1 {
		t.Fatalf("probe2 (same size, 1 byte modified) = %+v, want TotalFiles=1 NewFiles=1", probe2)
	}

	// Same byte length, different content, OLDER remote mtime -> must still report updated (no timestamp shortcut).
	if err := os.Chtimes(remoteFile, baseTime.Add(-10*time.Second), baseTime.Add(-10*time.Second)); err != nil {
		t.Fatal(err)
	}
	probe3, err := ProbeSessionConversationOn(sc, sess, canonProject, laptopHome)
	if err != nil {
		t.Fatalf("ProbeSessionConversationOn modified older mtime: %v", err)
	}
	if probe3.TotalFiles != 1 || probe3.NewFiles != 1 {
		t.Fatalf("probe3 (same size, older mtime, modified bytes) = %+v, want TotalFiles=1 NewFiles=1", probe3)
	}
}

func TestPullConversationPreservesConcurrentLocalCreationAndModification(t *testing.T) {
	project := filepath.Join(t.TempDir(), "race-app")
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	canonProject := CanonicalFolder(project)
	slug := agents.ConversationSlug(canonProject)

	remoteRoot := t.TempDir()
	remoteHome := filepath.Join(remoteRoot, "guest-home")
	remoteDir := filepath.Join(remoteHome, ".claude", "projects", slug)
	if err := os.MkdirAll(remoteDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sc := newTestSFTP(t, remoteRoot)
	sess := &Session{
		ID:    "race2345",
		Name:  "race-app",
		Agent: "claude",
		Cwd:   canonProject,
		Wall: &api.WallInfo{
			Level:          api.LevelProcess,
			GuestHome:      testSFTPPath(remoteHome),
			WorkspaceGuest: canonProject,
		},
	}

	t.Run("initially absent file created concurrently is not overwritten", func(t *testing.T) {
		laptopHome := t.TempDir()
		localDir := filepath.Join(laptopHome, ".claude", "projects", slug)
		if err := os.WriteFile(filepath.Join(remoteDir, "new.jsonl"), []byte(`{"remote":1}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		origHook := beforeCommitConvHook
		beforeCommitConvHook = func(destRel string) {
			if strings.HasSuffix(destRel, "new.jsonl") {
				_ = os.WriteFile(filepath.Join(localDir, "new.jsonl"), []byte(`{"local":"created-concurrently"}`+"\n"), 0o600)
			}
		}
		t.Cleanup(func() { beforeCommitConvHook = origHook })

		res, err := PullSessionConversationOn(sc, sess, canonProject, PullConversationOptions{HomeDir: laptopHome})
		if err != nil {
			t.Fatalf("PullSessionConversationOn: %v", err)
		}
		if res.Files != 0 || len(res.Diverged) != 1 {
			t.Fatalf("res = %+v, want Files=0 Diverged=1", res)
		}
		got, err := os.ReadFile(filepath.Join(localDir, "new.jsonl"))
		if err != nil || string(got) != `{"local":"created-concurrently"}`+"\n" {
			t.Fatalf("concurrently created file = (%q, %v), want preserved", got, err)
		}
	})

	t.Run("initially existing prefix file modified concurrently is not overwritten", func(t *testing.T) {
		laptopHome := t.TempDir()
		localDir := filepath.Join(laptopHome, ".claude", "projects", slug)
		if err := os.MkdirAll(localDir, 0o700); err != nil {
			t.Fatal(err)
		}
		turn1 := `{"turn":1}` + "\n"
		if err := os.WriteFile(filepath.Join(localDir, "new.jsonl"), []byte(turn1), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(remoteDir, "new.jsonl"), []byte(turn1+`{"turn":"remote"}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		localEdited := turn1 + `{"turn":"local-race"}` + "\n"
		origHook := beforeCommitConvHook
		beforeCommitConvHook = func(destRel string) {
			if strings.HasSuffix(destRel, "new.jsonl") {
				_ = os.WriteFile(filepath.Join(localDir, "new.jsonl"), []byte(localEdited), 0o600)
			}
		}
		t.Cleanup(func() { beforeCommitConvHook = origHook })

		res, err := PullSessionConversationOn(sc, sess, canonProject, PullConversationOptions{HomeDir: laptopHome})
		if err != nil {
			t.Fatalf("PullSessionConversationOn: %v", err)
		}
		if res.Files != 0 || len(res.Diverged) != 1 {
			t.Fatalf("res = %+v, want Files=0 Diverged=1", res)
		}
		got, err := os.ReadFile(filepath.Join(localDir, "new.jsonl"))
		if err != nil || string(got) != localEdited {
			t.Fatalf("concurrently edited file = (%q, %v), want %q", got, err, localEdited)
		}
	})
}

type failAfterReader struct {
	data []byte
	err  error
}

func (r *failAfterReader) Read(p []byte) (int, error) {
	if len(r.data) > 0 {
		n := copy(p, r.data)
		r.data = r.data[n:]
		return n, nil
	}
	return 0, r.err
}

func TestCompareReadersPropagatesTrailingReadError(t *testing.T) {
	boom := errors.New("boom-io")
	_, _, err := compareReaders(strings.NewReader("abc"), &failAfterReader{data: []byte("abc"), err: boom}, "a", "b")
	if !errors.Is(err, boom) {
		t.Fatalf("compareReaders trailing read err = %v, want %v", err, boom)
	}
	eq, pref, err := compareReaders(strings.NewReader("abc"), io.NopCloser(strings.NewReader("abcd")), "a", "b")
	if err != nil || eq || !pref {
		t.Fatalf("compareReaders prefix = (eq=%v, pref=%v, err=%v), want (false, true, nil)", eq, pref, err)
	}
}
