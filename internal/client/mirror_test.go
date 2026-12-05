package client

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
)

func runClientGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Laptop Dev",
		"GIT_AUTHOR_EMAIL=dev@laptop.example",
		"GIT_COMMITTER_NAME=Laptop Dev",
		"GIT_COMMITTER_EMAIL=dev@laptop.example",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestPrepareMirrorFolderGitRepoDirtySubdirAndDetached(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	home := t.TempDir()
	setTestHome(t, home)
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".claude", "CLAUDE.md"), []byte("# Hi\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	repo := filepath.Join(home, "src", "demo")
	sub := filepath.Join(repo, "pkg", "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	runClientGit(t, repo, "init", "-b", "main")
	runClientGit(t, repo, "config", "user.name", "Repo Author")
	runClientGit(t, repo, "config", "user.email", "author@repo.example")
	runClientGit(t, repo, "remote", "add", "origin", "git@github.com:org/demo.git")
	if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("ignored.log\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runClientGit(t, repo, "add", ".")
	runClientGit(t, repo, "commit", "-m", "init")

	// Dirty tracked edit + untracked file + ignored file.
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte("package main\n// dirty\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "extra.txt"), []byte("untracked\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "ignored.log"), []byte("ignore me\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var events []SeedProgress
	pm, err := PrepareMirrorFolder(context.Background(), sub, "claude", DefaultSettings(), Host{Name: "vps"}, func(ev SeedProgress) {
		events = append(events, ev)
	})
	if err != nil {
		t.Fatalf("PrepareMirrorFolder: %v", err)
	}
	defer pm.Cleanup()
	if len(events) != 1 || events[0].Kind != SeedProgressUntracked || events[0].Repo != "demo" || !slices.Equal(events[0].Files, []string{"pkg/sub/extra.txt"}) {
		t.Fatalf("progress events = %+v, want untracked [pkg/sub/extra.txt] for demo", events)
	}

	if pm.Mode != MirrorModeGit {
		t.Fatalf("Mode = %q, want git", pm.Mode)
	}
	wantHome := filepath.ToSlash(filepath.Clean(home))
	wantWS := filepath.ToSlash(filepath.Clean(repo))
	wantCwd := filepath.ToSlash(filepath.Clean(sub))
	if runtime.GOOS == "windows" {
		wantHome = api.DefaultGuestHome
		wantWS = "/work/demo"
		wantCwd = "/work/demo/pkg/sub"
	}
	if pm.GuestHome != wantHome {
		t.Fatalf("GuestHome = %q, want %q", pm.GuestHome, wantHome)
	}
	if pm.WorkspaceGuest != wantWS {
		t.Fatalf("WorkspaceGuest = %q, want %q", pm.WorkspaceGuest, wantWS)
	}
	if pm.GuestCwd != wantCwd {
		t.Fatalf("GuestCwd = %q, want %q", pm.GuestCwd, wantCwd)
	}
	if pm.RepoOrigin != "github.com/org/demo" {
		t.Fatalf("RepoOrigin = %q, want github.com/org/demo", pm.RepoOrigin)
	}
	if pm.GitUserName != "Repo Author" || pm.GitUserEmail != "author@repo.example" {
		t.Fatalf("Git identity = (%q, %q)", pm.GitUserName, pm.GitUserEmail)
	}
	if pm.Seed == nil || pm.Seed.Detached || pm.Seed.Branch != "main" || pm.Seed.PatchPath == "" {
		t.Fatalf("unexpected Seed: %+v", pm.Seed)
	}
	if len(pm.Seed.UntrackedFiles) != 1 || pm.Seed.UntrackedFiles[0] != "pkg/sub/extra.txt" {
		t.Fatalf("UntrackedFiles = %v, want [pkg/sub/extra.txt] (ignored.log excluded)", pm.Seed.UntrackedFiles)
	}
	if len(pm.HomeFiles) != 1 || pm.HomeFiles[0].RelPath != ".claude/CLAUDE.md" {
		t.Fatalf("HomeFiles = %+v", pm.HomeFiles)
	}

	// Detached HEAD should also succeed cleanly.
	head := runClientGit(t, repo, "rev-parse", "HEAD")
	runClientGit(t, repo, "checkout", "--detach", head)
	pmDet, err := PrepareMirrorFolder(context.Background(), repo, "claude", DefaultSettings(), Host{Name: "vps"}, nil)
	if err != nil {
		t.Fatalf("PrepareMirrorFolder detached: %v", err)
	}
	defer pmDet.Cleanup()
	if pmDet.Seed == nil || !pmDet.Seed.Detached {
		t.Fatalf("expected Detached=true, got %+v", pmDet.Seed)
	}
}

func TestPrepareMirrorFolderRefusesSensitiveAndEnforcesCPMax(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	home := t.TempDir()
	setTestHome(t, home)

	// Running directly in $HOME or a private folder (~/.ssh) is always refused,
	// even under the default mirror_private = "skip".
	if _, err := PrepareMirrorFolder(context.Background(), home, "claude", DefaultSettings(), Host{Name: "vps"}, nil); err == nil {
		t.Fatal("expected PrepareMirrorFolder($HOME) to fail")
	}
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var ue *UserError
	if _, err := PrepareMirrorFolder(context.Background(), sshDir, "claude", DefaultSettings(), Host{Name: "vps"}, nil); !errors.As(err, &ue) || ue.Code != "copy_sensitive" {
		t.Fatalf("expected copy_sensitive for ~/.ssh workspace under default skip, got %v", err)
	}

	// Untracked .env in a git repo is skipped by default and refused under mirror_private = "refuse".
	repo := filepath.Join(home, "repo")
	if err := os.MkdirAll(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	runClientGit(t, repo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "ok.txt"), []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runClientGit(t, repo, "add", "ok.txt")
	runClientGit(t, repo, "commit", "-m", "init")
	if err := os.WriteFile(filepath.Join(repo, ".env"), []byte("SECRET=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var skipEvents []SeedProgress
	pmSkip, err := PrepareMirrorFolder(context.Background(), repo, "claude", DefaultSettings(), Host{Name: "vps"}, func(ev SeedProgress) {
		skipEvents = append(skipEvents, ev)
	})
	if err != nil {
		t.Fatalf("PrepareMirrorFolder default skip with untracked .env: %v", err)
	}
	defer pmSkip.Cleanup()
	if !slices.Equal(pmSkip.LeftOnLaptop, []string{".env"}) {
		t.Fatalf("LeftOnLaptop = %v, want [.env]", pmSkip.LeftOnLaptop)
	}
	if len(pmSkip.Seed.UntrackedFiles) != 0 {
		t.Fatalf("UntrackedFiles = %v, want empty (.env skipped)", pmSkip.Seed.UntrackedFiles)
	}
	if len(skipEvents) != 1 || skipEvents[0].Kind != SeedProgressLeftOnLaptop || !slices.Equal(skipEvents[0].Files, []string{".env"}) {
		t.Fatalf("skipEvents = %+v, want left_on_laptop [.env]", skipEvents)
	}

	refuseSettings := DefaultSettings()
	refuseSettings.Sandbox.MirrorPrivate = api.MirrorPrivateRefuse
	_, err = PrepareMirrorFolder(context.Background(), repo, "claude", refuseSettings, Host{Name: "vps"}, nil)
	if !errors.As(err, &ue) || ue.Code != "copy_sensitive" {
		t.Fatalf("expected copy_sensitive for untracked .env with mirror_private=refuse, got %v", err)
	}
	// Per-host [host.sandbox] mirror_private = "refuse" overrides global "skip".
	_, err = PrepareMirrorFolder(context.Background(), repo, "claude", DefaultSettings(), Host{Name: "vps", Sandbox: &HostSandbox{MirrorPrivate: api.MirrorPrivateRefuse}}, nil)
	if !errors.As(err, &ue) || ue.Code != "copy_sensitive" {
		t.Fatalf("expected copy_sensitive for host mirror_private=refuse, got %v", err)
	}

	// Non-git folder over sandbox.cp_max is refused with cp_too_big.
	plain := filepath.Join(home, "notes")
	if err := os.MkdirAll(plain, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plain, "big.dat"), bytes.Repeat([]byte("a"), 2048), 0o644); err != nil {
		t.Fatal(err)
	}
	s := DefaultSettings()
	s.Sandbox.CPMax = "1K"
	_, err = PrepareMirrorFolder(context.Background(), plain, "claude", s, Host{Name: "vps"}, nil)
	if !errors.As(err, &ue) || ue.Code != "cp_too_big" {
		t.Fatalf("expected cp_too_big for non-git folder above cp_max, got %v", err)
	}

	// Non-git folder within cp_max succeeds and uses MirrorModeCopy.
	s.Sandbox.CPMax = "1M"
	pm, err := PrepareMirrorFolder(context.Background(), plain, "claude", s, Host{Name: "vps"}, nil)
	if err != nil {
		t.Fatalf("PrepareMirrorFolder non-git: %v", err)
	}
	defer pm.Cleanup()
	wantPlainWS := filepath.ToSlash(filepath.Clean(plain))
	if runtime.GOOS == "windows" {
		wantPlainWS = "/work/notes"
	}
	if pm.Mode != MirrorModeCopy || pm.WorkspaceGuest != wantPlainWS {
		t.Fatalf("unexpected non-git PreparedMirror: mode=%q ws=%q want ws=%q", pm.Mode, pm.WorkspaceGuest, wantPlainWS)
	}
}

func TestMirrorAgentsWithoutSettingsMirrorDoNotPanic(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	plain := filepath.Join(home, "work")
	if err := os.MkdirAll(plain, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plain, "hi.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, kind := range []string{"opencode", "gemini"} {
		files, cleanDirs, err := CollectAgentSettings(home, kind)
		if err != nil {
			t.Fatalf("CollectAgentSettings(%q): %v", kind, err)
		}
		if len(files) != 0 || len(cleanDirs) != 0 {
			t.Fatalf("CollectAgentSettings(%q) = (%v, %v), want empty", kind, files, cleanDirs)
		}
		pm, err := PrepareMirrorFolder(context.Background(), plain, kind, DefaultSettings(), Host{Name: "vps"}, nil)
		if err != nil {
			t.Fatalf("PrepareMirrorFolder(%q): %v", kind, err)
		}
		pm.Cleanup()
		ref, err := PrepareMirrorRefresh(context.Background(), plain, kind)
		if err != nil {
			t.Fatalf("PrepareMirrorRefresh(%q): %v", kind, err)
		}
		if len(ref.HomeFiles) != 0 || len(ref.HomeCleanDirs) != 0 {
			t.Fatalf("PrepareMirrorRefresh(%q) = %+v, want empty home files", kind, ref)
		}
	}
}

func TestPrepareMirrorFolderLeavesPrivateBehindInGitAndCopyModes(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	home := t.TempDir()
	setTestHome(t, home)

	// 1. Git repo: untracked .env.local + certs/[dev].pem, newly staged secret.key,
	//    modified tracked .env, plus allowed .env.example, edited main.go, and untracked notes.txt.
	repo := filepath.Join(home, "src", "app")
	if err := os.MkdirAll(filepath.Join(repo, "certs"), 0o700); err != nil {
		t.Fatal(err)
	}
	runClientGit(t, repo, "init", "-b", "main")
	for rel, body := range map[string]string{
		"main.go": "package main\n",
		".env":    "OLD=1\n",
	} {
		if err := os.WriteFile(filepath.Join(repo, rel), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runClientGit(t, repo, "add", "main.go", ".env")
	runClientGit(t, repo, "commit", "-m", "init")

	for rel, body := range map[string]string{
		"main.go":         "package main\n// changed\n",
		".env":            "TOP_SECRET_TRACKED=should-not-patch\n",
		"secret.key":      "PRIVATE_KEY_STAGED=should-not-patch\n",
		".env.local":      "LOCAL_SECRET=should-not-upload\n",
		"certs/[dev].pem": "PEM_SECRET=should-not-upload\n",
		".env.example":    "PORT=3000\n",
		"notes.txt":       "keep me\n",
	} {
		if err := os.WriteFile(filepath.Join(repo, filepath.FromSlash(rel)), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runClientGit(t, repo, "add", "secret.key")

	var gitEvents []SeedProgress
	pm, err := PrepareMirrorFolder(context.Background(), repo, "claude", DefaultSettings(), Host{Name: "vps"}, func(ev SeedProgress) {
		gitEvents = append(gitEvents, ev)
	})
	if err != nil {
		t.Fatalf("PrepareMirrorFolder git skip: %v", err)
	}
	defer pm.Cleanup()

	wantLeft := []string{".env", ".env.local", "certs/[dev].pem", "secret.key"}
	if !slices.Equal(pm.LeftOnLaptop, wantLeft) {
		t.Fatalf("git LeftOnLaptop = %v, want %v", pm.LeftOnLaptop, wantLeft)
	}
	var gotLeftEvent []string
	for _, ev := range gitEvents {
		if ev.Kind == SeedProgressLeftOnLaptop {
			gotLeftEvent = ev.Files
		}
	}
	if !slices.Equal(gotLeftEvent, wantLeft) {
		t.Fatalf("left_on_laptop progress = %v, want %v", gotLeftEvent, wantLeft)
	}
	wantUntracked := []string{".env.example", "notes.txt"}
	if !slices.Equal(pm.Seed.UntrackedFiles, wantUntracked) {
		t.Fatalf("UntrackedFiles = %v, want %v", pm.Seed.UntrackedFiles, wantUntracked)
	}
	if pm.Seed.PatchPath == "" {
		t.Fatal("expected uncommitted.patch for main.go edit")
	}
	patchBytes, err := os.ReadFile(pm.Seed.PatchPath)
	if err != nil {
		t.Fatalf("read patch: %v", err)
	}
	patchStr := string(patchBytes)
	if !strings.Contains(patchStr, "// changed") {
		t.Fatalf("patch missing main.go change:\n%s", patchStr)
	}
	for _, secret := range []string{"TOP_SECRET_TRACKED", "PRIVATE_KEY_STAGED", "LOCAL_SECRET", "PEM_SECRET"} {
		if strings.Contains(patchStr, secret) {
			t.Errorf("uncommitted.patch leaked skipped secret %q:\n%s", secret, patchStr)
		}
	}

	// Refuse mode must fail on staged secret.key too.
	refuse := DefaultSettings()
	refuse.Sandbox.MirrorPrivate = api.MirrorPrivateRefuse
	var ue *UserError
	if _, err := PrepareMirrorFolder(context.Background(), repo, "claude", refuse, Host{Name: "vps"}, nil); !errors.As(err, &ue) || ue.Code != "copy_sensitive" {
		t.Fatalf("mirror_private=refuse err = %v, want copy_sensitive", err)
	}

	// If ONLY a newly staged private file is dirty, uncommitted.patch is omitted.
	onlyStaged := filepath.Join(home, "src", "staged-only")
	if err := os.MkdirAll(onlyStaged, 0o700); err != nil {
		t.Fatal(err)
	}
	runClientGit(t, onlyStaged, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(onlyStaged, "a.txt"), []byte("a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runClientGit(t, onlyStaged, "add", "a.txt")
	runClientGit(t, onlyStaged, "commit", "-m", "init")
	if err := os.WriteFile(filepath.Join(onlyStaged, ".env.local"), []byte("STAGED_ONLY=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runClientGit(t, onlyStaged, "add", ".env.local")
	pmStaged, err := PrepareMirrorFolder(context.Background(), onlyStaged, "claude", DefaultSettings(), Host{Name: "vps"}, nil)
	if err != nil {
		t.Fatalf("PrepareMirrorFolder staged-only: %v", err)
	}
	defer pmStaged.Cleanup()
	if pmStaged.Seed.PatchPath != "" || pmStaged.Seed.PatchSize != 0 {
		t.Fatalf("expected empty patch when only private file staged, got path=%q size=%d", pmStaged.Seed.PatchPath, pmStaged.Seed.PatchSize)
	}
	if !slices.Equal(pmStaged.LeftOnLaptop, []string{".env.local"}) {
		t.Fatalf("staged-only LeftOnLaptop = %v, want [.env.local]", pmStaged.LeftOnLaptop)
	}

	// 2. Non-git folder copy mode: skips private files/dirs, does not upload them,
	//    and does not count their bytes toward sandbox.cp_max.
	plain := filepath.Join(home, "plain-proj")
	if err := os.MkdirAll(filepath.Join(plain, "certs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(plain, "credentials"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plain, "ok.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plain, ".env.local"), bytes.Repeat([]byte("S"), 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plain, "certs", "dev.pem"), []byte("PEM"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plain, "credentials", "token.json"), []byte("TOK"), 0o600); err != nil {
		t.Fatal(err)
	}
	smallCap := DefaultSettings()
	smallCap.Sandbox.CPMax = "1K"
	var copyEvents []SeedProgress
	pmCopy, err := PrepareMirrorFolder(context.Background(), plain, "claude", smallCap, Host{Name: "vps"}, func(ev SeedProgress) {
		copyEvents = append(copyEvents, ev)
	})
	if err != nil {
		t.Fatalf("PrepareMirrorFolder non-git skip: %v", err)
	}
	defer pmCopy.Cleanup()
	wantCopyLeft := []string{".env.local", "certs/dev.pem", "credentials"}
	if !slices.Equal(pmCopy.LeftOnLaptop, wantCopyLeft) {
		t.Fatalf("copy LeftOnLaptop = %v, want %v", pmCopy.LeftOnLaptop, wantCopyLeft)
	}
	if len(copyEvents) != 1 || copyEvents[0].Kind != SeedProgressLeftOnLaptop || !slices.Equal(copyEvents[0].Files, wantCopyLeft) {
		t.Fatalf("copy progress = %+v, want left_on_laptop %v", copyEvents, wantCopyLeft)
	}

	stageDir := t.TempDir()
	sc := newTestSFTP(t, stageDir)
	if _, _, err := UploadMirrorStage(sc, pmCopy); err != nil {
		t.Fatalf("UploadMirrorStage non-git skip: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stageDir, "workspace", "ok.txt")); err != nil {
		t.Fatalf("ok.txt missing from stage: %v", err)
	}
	for _, absent := range []string{".env.local", filepath.Join("certs", "dev.pem"), "credentials"} {
		if _, err := os.Stat(filepath.Join(stageDir, "workspace", absent)); !os.IsNotExist(err) {
			t.Errorf("skipped private path %s leaked into SFTP stage!", absent)
		}
	}

	// Refuse mode rejects non-git folder with private files.
	if _, err := PrepareMirrorFolder(context.Background(), plain, "claude", refuse, Host{Name: "vps"}, nil); !errors.As(err, &ue) || ue.Code != "copy_sensitive" {
		t.Fatalf("non-git refuse err = %v, want copy_sensitive", err)
	}

	// Invalid mirror_private value fails cleanly with bad_config.
	bad := DefaultSettings()
	bad.Sandbox.MirrorPrivate = "maybe"
	if _, err := PrepareMirrorFolder(context.Background(), plain, "claude", bad, Host{Name: "vps"}, nil); !errors.As(err, &ue) || ue.Code != "bad_config" {
		t.Fatalf("invalid mirror_private err = %v, want bad_config", err)
	}
}

func TestResolveMirrorGuestPathsWindows(t *testing.T) {
	gh, ws, cwd, err := resolveMirrorGuestPaths(`C:\Work\dev`, `C:\Work\dev\src\demo`, "pkg/sub")
	if err != nil {
		t.Fatalf("resolveMirrorGuestPaths valid windows project: %v", err)
	}
	if gh != api.DefaultGuestHome || ws != "/work/demo" || cwd != "/work/demo/pkg/sub" {
		t.Fatalf("got (%q, %q, %q), want (%q, /work/demo, /work/demo/pkg/sub)", gh, ws, cwd, api.DefaultGuestHome)
	}

	var ue *UserError
	for _, badWS := range []string{`C:\Work\dev`, `c:\work\dev\`, `C:\Work`, `C:\`} {
		if _, _, _, err := resolveMirrorGuestPaths(`C:\Work\dev`, badWS, ""); !errors.As(err, &ue) || ue.Code != "bad_path" {
			t.Fatalf("resolveMirrorGuestPaths(HOME, %q) = %v, want bad_path", badWS, err)
		}
	}

	gh, ws, cwd, err = resolveMirrorGuestPaths(`C:\Work\dev`, `D:\`, "")
	if err != nil {
		t.Fatalf("resolveMirrorGuestPaths other drive root: %v", err)
	}
	if gh != api.DefaultGuestHome || ws != "/work/project" || cwd != "/work/project" {
		t.Fatalf("drive root got (%q, %q, %q), want (%q, /work/project, /work/project)", gh, ws, cwd, api.DefaultGuestHome)
	}
}
