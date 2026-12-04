package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/pkg/sftp"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestResolveSandboxSizesAppliesHostCopyCPAndSeedMaxOverrides(t *testing.T) {
	var s Settings
	s.Sandbox.CopyMax = "16M"
	s.Sandbox.CPMax = "32M"
	s.Sandbox.SeedMax = "128M"
	h := Host{
		Name: "bigbox",
		Sandbox: &HostSandbox{
			CopyMax: "64M",
			CPMax:   "96M",
			SeedMax: "512M",
		},
	}
	got, err := ResolveSandboxSizes(s, h)
	if err != nil {
		t.Fatalf("ResolveSandboxSizes: %v", err)
	}
	if got.CopyMax != 64<<20 || got.CPMax != 96<<20 || got.SeedMax != 512<<20 {
		t.Fatalf("ResolveSandboxSizes = (copy=%d cp=%d seed=%d), want (64M, 96M, 512M)",
			got.CopyMax, got.CPMax, got.SeedMax)
	}
}

func TestPasteGuardFailsClosedWhenHomeUnavailable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX HOME env semantics")
	}
	tmp := t.TempDir()
	p := filepath.Join(tmp, "note.txt")
	if err := os.WriteFile(p, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", "")

	if why := CheckSensitiveLocalPath(p); why == "" || !strings.Contains(why, "could not be checked") {
		t.Fatalf("CheckSensitiveLocalPath with empty HOME = %q, want fail-closed error", why)
	}
	f, why := openDropped(p)
	if f != nil {
		_ = f.Close()
		t.Fatalf("openDropped opened %s despite empty HOME", p)
	}
	if why == "" || !strings.Contains(why, "could not be checked") {
		t.Fatalf("openDropped with empty HOME = %q, want fail-closed error", why)
	}
}

func TestLogicalWorkspaceRootAllowsDotDotPrefixedChildDir(t *testing.T) {
	repo := t.TempDir()
	child := filepath.Join(repo, "..cache")
	if err := os.MkdirAll(child, 0o700); err != nil {
		t.Fatal(err)
	}
	wsRoot, relSub := logicalWorkspaceRoot(repo, child)
	if wsRoot != filepath.Clean(repo) || relSub != "..cache" {
		t.Fatalf("logicalWorkspaceRoot = (%q, %q), want (%q, %q)", wsRoot, relSub, filepath.Clean(repo), "..cache")
	}
}

func TestGitMirrorCatchesPrivateAncestorDirectoryNames(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	repo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.invalid",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.invalid",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-q")
	credDir := filepath.Join(repo, "credentials")
	if err := os.MkdirAll(credDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(credDir, "tracked.json"), []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "credentials/tracked.json")
	runGit("commit", "-q", "-m", "init")

	// Modify tracked file and create untracked file inside credentials/.
	if err := os.WriteFile(filepath.Join(credDir, "tracked.json"), []byte("v2-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(credDir, "token.json"), []byte("secret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	excluded, err := collectMirrorPrivateDiffPaths(ctx, repo, api.MirrorPrivateSkip)
	if err != nil {
		t.Fatalf("collectMirrorPrivateDiffPaths skip: %v", err)
	}
	if len(excluded) != 1 || excluded[0] != "credentials/tracked.json" {
		t.Fatalf("excluded = %v, want [credentials/tracked.json]", excluded)
	}
	if _, err := collectMirrorPrivateDiffPaths(ctx, repo, api.MirrorPrivateRefuse); err == nil {
		t.Fatal("collectMirrorPrivateDiffPaths refuse succeeded on credentials/tracked.json")
	}

	files, _, left, _, err := collectMirrorUntracked(ctx, repo, 0, 1<<20, api.MirrorPrivateSkip)
	if err != nil {
		t.Fatalf("collectMirrorUntracked skip: %v", err)
	}
	if len(files) != 0 || len(left) != 1 || left[0] != "credentials/token.json" {
		t.Fatalf("untracked skip = (files=%v left=%v), want ([], [credentials/token.json])", files, left)
	}
	if _, _, _, _, err := collectMirrorUntracked(ctx, repo, 0, 1<<20, api.MirrorPrivateRefuse); err == nil {
		t.Fatal("collectMirrorUntracked refuse succeeded on credentials/token.json")
	}
}

func TestStreamGitDiffToFileEnforcesCapWithoutBufferingAll(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	repo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.invalid",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.invalid",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-q")
	blob := filepath.Join(repo, "blob.bin")
	if err := os.WriteFile(blob, []byte("small\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "blob.bin")
	runGit("commit", "-q", "-m", "init")

	big := make([]byte, 512<<10)
	if _, err := rand.Read(big); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blob, big, 0o600); err != nil {
		t.Fatal(err)
	}

	tmpDir := t.TempDir()
	_, err := prepareMirrorGitSeed(context.Background(), repo, tmpDir, 10<<20, 1024, "", "", api.MirrorPrivateSkip, nil)
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "cp_too_big" {
		t.Fatalf("prepareMirrorGitSeed err = %#v, want UserError{Code:cp_too_big}", err)
	}
	if _, statErr := os.Stat(filepath.Join(tmpDir, "uncommitted.patch")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("oversized uncommitted.patch was not cleaned up: %v", statErr)
	}
	// Streaming stops right after crossing cpMax rather than reporting the full 512 KiB+ diff.
	if strings.Contains(ue.Msg, "MiB") || strings.Contains(ue.Msg, "512") {
		t.Fatalf("error %q suggests the full diff was buffered before stopping", ue.Msg)
	}
}

func TestMirrorUploadRefusesInRootAncestorSymlinkSwap(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks require elevated privileges on Windows")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, "credentials"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "credentials", "data.txt"), []byte("TOP_SECRET_TOKEN"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("credentials", filepath.Join(repo, "sub")); err != nil {
		t.Fatal(err)
	}

	stageDir := t.TempDir()
	bundle := filepath.Join(t.TempDir(), "mirror.bundle")
	if err := os.WriteFile(bundle, []byte("bundle"), 0o600); err != nil {
		t.Fatal(err)
	}

	sc := newTestSFTP(t, stageDir)

	_, err := uploadMirrorGitSeed(sc, &PreparedMirrorSeed{
		Name:           "repo",
		BundlePath:     bundle,
		UntrackedTop:   repo,
		UntrackedFiles: []string{"sub/data.txt"},
	}, 1<<20, "", false)
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "copy_sensitive" {
		t.Fatalf("uploadMirrorGitSeed err = %#v, want copy_sensitive refusal", err)
	}
	if _, statErr := os.Stat(filepath.Join(stageDir, "untracked", "0", "sub", "data.txt")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("symlink-swapped secret file was uploaded to stage: %v", statErr)
	}
}

func TestCollectAgentSettingsFailsOnUnreadableDirAndBoundsRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX chmod 0000 semantics")
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores mode 0000")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	cmdDir := filepath.Join(home, ".claude", "commands")
	if err := os.MkdirAll(cmdDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cmdDir, "review.md"), []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cmdDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(cmdDir, 0o700) })

	files, cleanDirs, err := CollectAgentSettings(home, "claude")
	if err == nil {
		t.Fatalf("CollectAgentSettings on unreadable dir returned nil error (files=%d, cleanDirs=%v)", len(files), cleanDirs)
	}
	if len(cleanDirs) != 0 {
		t.Fatalf("cleanDirs = %v on error, want nil so guest dir is not cleared", cleanDirs)
	}

	// Restore permissions and verify oversized settings file fails closed via bounded read.
	if err := os.Chmod(cmdDir, 0o700); err != nil {
		t.Fatal(err)
	}
	big := bytes.Repeat([]byte("a"), int(api.MaxMirrorHomeFileBytes)+64)
	if err := os.WriteFile(filepath.Join(cmdDir, "review.md"), big, 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err = CollectAgentSettings(home, "claude")
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "mirror_settings_too_big" {
		t.Fatalf("oversized CollectAgentSettings err = %#v, want mirror_settings_too_big", err)
	}
}

func TestPrepareMirrorFolderSurfacesGitInspectionFailures(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)

	// 1. Confirmed unborn repository still falls back to MirrorModeCopy.
	unborn := filepath.Join(home, "unborn")
	if err := os.MkdirAll(unborn, 0o700); err != nil {
		t.Fatal(err)
	}
	runClientGit(t, unborn, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(unborn, "readme.txt"), []byte("hi\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pmUnborn, err := PrepareMirrorFolder(context.Background(), unborn, "claude", DefaultSettings(), Host{Name: "vps"}, nil)
	if err != nil {
		t.Fatalf("PrepareMirrorFolder(unborn): %v", err)
	}
	pmUnborn.Cleanup()
	if pmUnborn.Mode != MirrorModeCopy {
		t.Fatalf("unborn repo Mode = %q, want copy", pmUnborn.Mode)
	}

	// 2. Corrupt .git metadata must fail instead of falling back to copy mode.
	corruptGit := filepath.Join(home, "corrupt-git")
	if err := os.MkdirAll(filepath.Join(corruptGit, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(corruptGit, ".git", "HEAD"), []byte("not a valid head\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if pm, err := PrepareMirrorFolder(context.Background(), corruptGit, "claude", DefaultSettings(), Host{Name: "vps"}, nil); err == nil {
		pm.Cleanup()
		t.Fatal("PrepareMirrorFolder succeeded on corrupt .git, want error")
	}

	// 3. Corrupt HEAD in an otherwise initialized repository must fail.
	corruptHead := filepath.Join(home, "corrupt-head")
	if err := os.MkdirAll(corruptHead, 0o700); err != nil {
		t.Fatal(err)
	}
	runClientGit(t, corruptHead, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(corruptHead, ".git", "HEAD"), []byte("0000000000000000000000000000000000000000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if pm, err := PrepareMirrorFolder(context.Background(), corruptHead, "claude", DefaultSettings(), Host{Name: "vps"}, nil); err == nil {
		pm.Cleanup()
		t.Fatal("PrepareMirrorFolder succeeded on corrupt HEAD, want error")
	}

	// 4. Missing git on PATH must fail instead of silently copying a repository.
	validRepo := filepath.Join(home, "valid-repo")
	if err := os.MkdirAll(validRepo, 0o700); err != nil {
		t.Fatal(err)
	}
	runClientGit(t, validRepo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(validRepo, "a.txt"), []byte("a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runClientGit(t, validRepo, "add", "a.txt")
	runClientGit(t, validRepo, "commit", "-m", "init")
	t.Setenv("PATH", t.TempDir())
	var ue *UserError
	if pm, err := PrepareMirrorFolder(context.Background(), validRepo, "claude", DefaultSettings(), Host{Name: "vps"}, nil); !errors.As(err, &ue) || ue.Code != "no_git" {
		if pm != nil {
			pm.Cleanup()
		}
		t.Fatalf("PrepareMirrorFolder without git err = %#v, want no_git", err)
	}
}

type failSetstatHandler struct {
	base sftp.FileCmder
}

func (h failSetstatHandler) Filecmd(r *sftp.Request) error {
	if r.Method == "Setstat" {
		return sftp.ErrSSHFxPermissionDenied
	}
	return h.base.Filecmd(r)
}

func TestUploadCheckedMirrorFileReturnsChmodError(t *testing.T) {
	home := setHome(t)
	work := filepath.Join(home, "proj")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "run.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	folders, err := privateFolderInfos()
	if err != nil {
		t.Fatal(err)
	}
	base, why, err := openCheckedBaseDir(work, folders)
	if err != nil || why != "" {
		t.Fatalf("openCheckedBaseDir: why=%q err=%v", why, err)
	}
	defer base.Close()

	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	handlers := sftp.InMemHandler()
	handlers.FileCmd = failSetstatHandler{base: handlers.FileCmd}
	srv := sftp.NewRequestServer(testPipeRWC{r: c2sR, w: s2cW}, handlers)
	go func() {
		_ = srv.Serve()
		_ = s2cW.Close()
	}()
	sc, err := sftp.NewClientPipe(s2cR, c2sW)
	if err != nil {
		t.Fatalf("sftp client: %v", err)
	}
	t.Cleanup(func() {
		_ = sc.Close()
		_ = c2sW.Close()
	})

	_, err = uploadCheckedMirrorFile(sc, base, "run.sh", "/workspace/run.sh", 1<<20)
	if err == nil {
		t.Fatal("uploadCheckedMirrorFile ignored Chmod failure, want error")
	}
	if !strings.Contains(err.Error(), "run.sh") {
		t.Fatalf("uploadCheckedMirrorFile error = %q, want affected path run.sh", err.Error())
	}
}

func TestStreamGitDiffToFileDoesNotLeakPipeOnOpenError(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("/proc/self/fd leak check is Linux-only")
	}
	countFDs := func() int {
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatalf("read /proc/self/fd: %v", err)
		}
		return len(entries)
	}

	oldGC := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(oldGC)

	missingDst := filepath.Join(t.TempDir(), "no-such-dir", "uncommitted.patch")
	before := countFDs()
	for range 8 {
		if _, _, err := streamGitDiffToFile(context.Background(), t.TempDir(), missingDst, 1024, "diff"); err == nil {
			t.Fatal("streamGitDiffToFile succeeded for missing parent dir, want error")
		}
	}
	after := countFDs()
	if after > before+2 {
		t.Fatalf("file descriptor count grew from %d to %d after failed OpenFile calls (leaked pipes)", before, after)
	}
}
