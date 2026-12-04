package host

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/testhome"
)

// TestBuildManifestMatchesIdentityNameAndHolderRequestMarshalError verifies
// Codex #14 (session name resolved once before worktree creation) and Agy #7
// (HolderRequest surfaces json.Marshal error; List skips invalid session dirs).
func TestBuildManifestMatchesIdentityNameAndHolderRequestMarshalError(t *testing.T) {
	home := testhome.TempDir(t, "opsn-")
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(home, "run"))

	// 1. Unnamed worktree session: env SANDBOX and Manifest.Name/SandboxName match.
	origCwd := filepath.Join(home, "myrepo")
	wtCwd := filepath.Join(home, "worktrees", "myrepo", "myrepo-abcd2345")
	const id = "abcd2345"
	name := folderName(origCwd)
	env := applyUserAndIdentityEnv(nil, nil, id, "box", "shell", name, false)
	m := buildManifest(NewArgs{}, id, name, wtCwd, "shell", []string{"/bin/sh"}, env, "xterm-256color", nil, &GitInfo{Worktree: wtCwd}, sessionHooks{}, agents.Agent{}, false, false, nil, "")
	if m.Name != "myrepo" || m.SandboxName != "myrepo" {
		t.Fatalf("Manifest Name/SandboxName = (%q, %q), want (myrepo, myrepo)", m.Name, m.SandboxName)
	}
	if got := envValue(m.Env, brand.EnvPrefix()+"SANDBOX"); got != m.Name {
		t.Fatalf("SANDBOX env = %q, want %q", got, m.Name)
	}

	// 2. HolderRequest returns marshal error instead of sending empty args.
	_, err := HolderRequest(id, "test", make(chan int), time.Second)
	if err == nil || !strings.Contains(err.Error(), "encode test args") {
		t.Fatalf("HolderRequest(unmarshalable) = %v, want encode args error", err)
	}

	// 3. List filters invalid subdirectories and succeeds with bounded workers.
	if err := os.MkdirAll(filepath.Join(paths.SessionsDir(), "not-valid-id"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := (&Manifest{Schema: 1, ID: id, Name: "valid-one"}).Save(); err != nil {
		t.Fatal(err)
	}
	list, err := List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 1 || list[0].ID != id {
		t.Fatalf("List() = %+v, want only %s", list, id)
	}

	// 4. Corrupt manifest in a valid-ID session dir surfaces an error instead of vanishing (Codex #10).
	const badID = "badl2345"
	if err := os.MkdirAll(paths.SessionDir(badID), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Manifest(badID), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	list2, err := List()
	if err == nil || !strings.Contains(err.Error(), badID) {
		t.Fatalf("List(corrupt manifest) = (%+v, %v), want error mentioning %s", list2, err, badID)
	}
	if len(list2) != 1 || list2[0].ID != id {
		t.Fatalf("List(corrupt manifest) returned valid sessions = %+v, want %s", list2, id)
	}
}

// TestNewDiscardsWorktreeWhenDeferredSaveFails verifies Agy #7: when New fails
// after makeWorktree before a manifest exists, the new worktree and branch are
// discarded instead of leaking.
func TestNewDiscardsWorktreeWhenDeferredSaveFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses read-only directory permissions")
	}
	home := testhome.TempDir(t, "wtclean-")
	stateDir := filepath.Join(home, "state")
	dataDir := filepath.Join(home, "data")
	runDir := filepath.Join(home, "run")
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", stateDir)
	t.Setenv("XDG_DATA_HOME", dataDir)
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	repoDir := filepath.Join(home, "repo")
	if err := os.MkdirAll(repoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repoDir, "a.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "a.txt")
	runGit("commit", "-m", "init")

	// Make sessions dir readable (so unusedID succeeds) but unwritable (so
	// saveDeferredSession fails before creating manifest.json).
	sessDir := paths.SessionsDir()
	if err := os.MkdirAll(sessDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sessDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sessDir, 0o700) })

	_, err := New(NewArgs{
		Cwd:        repoDir,
		Argv:       []string{"/bin/sh", "-c", "true"},
		Worktree:   true,
		DeferStart: true,
		Setup:      api.SetupSkip,
	})
	if err == nil {
		t.Fatal("New(DeferStart) with read-only sessions dir succeeded, want error")
	}
	branches := runGit("branch", "--list")
	if branches != "* main" {
		t.Fatalf("leaked branch after failed New: %q, want only \"* main\"", branches)
	}
	wtEntries, _ := os.ReadDir(filepath.Join(WorktreesDir(), "repo"))
	if len(wtEntries) != 0 {
		t.Fatalf("leaked worktree entries after failed New: %v", wtEntries)
	}
}
