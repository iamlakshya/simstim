package client

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

func runGitForSeedTest(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Tester",
		"GIT_AUTHOR_EMAIL=tester@example.com",
		"GIT_COMMITTER_NAME=Tester",
		"GIT_COMMITTER_EMAIL=tester@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func initTestSeedRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repo := t.TempDir()
	runGitForSeedTest(t, repo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitForSeedTest(t, repo, "add", "README.md")
	runGitForSeedTest(t, repo, "commit", "-m", "init")
	return repo
}

func TestPrepareSeedsDirtyBatchesHashObjectAndPreservesRawBytes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell wrapper and symlink test")
	}
	repo := initTestSeedRepo(t)

	// Configure a failing clean filter to ensure --no-filters is preserved when batching.
	if err := os.WriteFile(filepath.Join(repo, ".gitattributes"), []byte("*.raw filter=boom\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitForSeedTest(t, repo, "config", "filter.boom.clean", "exit 99")

	// Create 215 regular files (exceeding maxHashObjectBatchFiles=200) including spaces & exec mode.
	for i := range 215 {
		name := fmt.Sprintf("dir/file %03d.raw", i)
		p := filepath.Join(repo, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		mode := os.FileMode(0o600)
		if i == 0 {
			mode = 0o700
		}
		if err := os.WriteFile(p, []byte(fmt.Sprintf("content-%d\n", i)), mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("README.md", filepath.Join(repo, "readme-link")); err != nil {
		t.Fatal(err)
	}

	// Wrap git to count hash-object invocations.
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	countFile := filepath.Join(binDir, "hash_object.log")
	wrapper := "#!/bin/sh\n" +
		"for a in \"$@\"; do\n" +
		"  if [ \"$a\" = \"hash-object\" ]; then echo hit >> " + ShellQuote(countFile) + "; break; fi\n" +
		"done\n" +
		"exec " + ShellQuote(realGit) + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(binDir, "git"), []byte(wrapper), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	seeds, err := PrepareSeeds(context.Background(), []string{repo}, "", true, 0, nil)
	if err != nil {
		t.Fatalf("PrepareSeeds(dirty): %v", err)
	}
	defer seeds.Cleanup()

	rawLog, err := os.ReadFile(countFile)
	if err != nil {
		t.Fatalf("read hash-object log: %v", err)
	}
	calls := len(strings.Split(strings.TrimSpace(string(rawLog)), "\n"))
	// 215+ regular files in batches of 200 + 1 symlink => far fewer than 20 calls.
	if calls > 10 {
		t.Fatalf("dirty seed spawned git hash-object %d times for 215+ files, want batched <=10", calls)
	}

	// Clone the resulting bundle and verify a file from each batch, exec bit and symlink survived.
	cloneDir := filepath.Join(t.TempDir(), "clone")
	runGitForSeedTest(t, t.TempDir(), "clone", "-b", "main", seeds.Items[0].BundlePath, cloneDir)
	got, err := os.ReadFile(filepath.Join(cloneDir, "dir/file 214.raw"))
	if err != nil || string(got) != "content-214\n" {
		t.Fatalf("cloned file 214 = (%q, %v), want content-214", got, err)
	}
	fi, err := os.Stat(filepath.Join(cloneDir, "dir/file 000.raw"))
	if err != nil || fi.Mode().Perm()&0o111 == 0 {
		t.Fatalf("cloned file 000 executable mode lost: fi=%v err=%v", fi, err)
	}
	linkTarget, err := os.Readlink(filepath.Join(cloneDir, "readme-link"))
	if err != nil || linkTarget != "README.md" {
		t.Fatalf("cloned symlink = (%q, %v), want README.md", linkTarget, err)
	}
}

func TestCreateBoundedGitBundleEnforcesLimitWhileStreaming(t *testing.T) {
	t.Parallel()
	repo := initTestSeedRepo(t)
	blob := make([]byte, 64<<10)
	if _, err := rand.Read(blob); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "big.bin"), blob, 0o600); err != nil {
		t.Fatal(err)
	}
	runGitForSeedTest(t, repo, "add", "big.bin")
	runGitForSeedTest(t, repo, "commit", "-m", "add big blob")

	for _, dirty := range []bool{false, true} {
		name := "clean"
		if dirty {
			name = "dirty"
		}
		t.Run(name, func(t *testing.T) {
			_, err := PrepareSeeds(context.Background(), []string{repo}, "", dirty, 4<<10, nil)
			var ue *UserError
			if !errors.As(err, &ue) || ue.Code != "seed_too_big" || ue.Kind != KindRefused {
				t.Fatalf("PrepareSeeds(%s) err = %#v, want seed_too_big/KindRefused", name, err)
			}
		})
	}
}

func TestCreateBoundedGitBundleCancelsGitOnEarlyCopyErrorWithoutDeadlock(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX mkfifo test")
	}
	if _, err := exec.LookPath("mkfifo"); err != nil {
		t.Skip("mkfifo not installed")
	}
	t.Parallel()
	repo := initTestSeedRepo(t)
	// Commit a 256 KiB incompressible blob (> 64 KiB pipe buffer) so git bundle
	// blocks on stdout unless createBoundedGitBundle cancels and closes stdout.
	blob := make([]byte, 256<<10)
	if _, err := rand.Read(blob); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "big.bin"), blob, 0o600); err != nil {
		t.Fatal(err)
	}
	runGitForSeedTest(t, repo, "add", "big.bin")
	runGitForSeedTest(t, repo, "commit", "-m", "add 256 KiB blob")

	fifo := filepath.Join(t.TempDir(), "bundle.fifo")
	if out, err := exec.Command("mkfifo", fifo).CombinedOutput(); err != nil {
		t.Fatalf("mkfifo: %v\n%s", err, out)
	}
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		rf, err := os.OpenFile(fifo, os.O_RDONLY, 0)
		if err != nil {
			return
		}
		buf := make([]byte, 16)
		_, _ = rf.Read(buf)
		_ = rf.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	_, err := createBoundedGitBundle(ctx, repo, repo, "HEAD", fifo, 10<<20, "repo")
	<-readerDone
	if time.Since(start) > 3*time.Second {
		t.Fatalf("createBoundedGitBundle hung on copyErr for %v", time.Since(start))
	}
	if err == nil || !strings.Contains(err.Error(), "write seed bundle:") {
		t.Fatalf("createBoundedGitBundle on EPIPE = %v, want wrapped write seed bundle error", err)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("createBoundedGitBundle timed out instead of surfacing copyErr: %v", err)
	}
}

func TestInspectGitHeadSetupScriptsRejectsOversizedScriptAndMatchesValidHash(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("executable mode bits test on unix")
	}
	t.Parallel()
	repo := initTestSeedRepo(t)
	hookDir := filepath.Join(repo, "."+brand.Name)
	if err := os.MkdirAll(hookDir, 0o700); err != nil {
		t.Fatal(err)
	}
	setupPath := filepath.Join(hookDir, "setup")
	if err := os.WriteFile(setupPath, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	runGitForSeedTest(t, repo, "add", "."+brand.Name+"/setup")
	runGitForSeedTest(t, repo, "commit", "-m", "add small setup script")

	gotSmall := inspectGitHeadSetupScripts(context.Background(), repo)
	wantSmall := sandbox.InspectSetupScriptsContext(context.Background(), repo, repo)
	if gotSmall == nil || wantSmall == nil || gotSmall.Hash != wantSmall.Hash || gotSmall.ErrorCode != "" {
		t.Fatalf("small setup script = %+v, want hash %+v", gotSmall, wantSmall)
	}

	// Commit an executable setup script larger than sandbox.MaxSetupScriptBytes (1 MiB).
	bigScript := make([]byte, sandbox.MaxSetupScriptBytes+64)
	copy(bigScript, "#!/bin/sh\n# ")
	for i := 12; i < len(bigScript); i++ {
		bigScript[i] = 'a'
	}
	if err := os.WriteFile(setupPath, bigScript, 0o755); err != nil {
		t.Fatal(err)
	}
	runGitForSeedTest(t, repo, "add", "."+brand.Name+"/setup")
	runGitForSeedTest(t, repo, "commit", "-m", "oversized setup script")

	gotBig := inspectGitHeadSetupScripts(context.Background(), repo)
	if gotBig == nil || gotBig.ErrorCode != api.CodeSetupUnreadable || !strings.Contains(gotBig.ErrorMessage, "1 MiB") {
		t.Fatalf("oversized setup script = %+v, want ErrorCode=%s mentioning 1 MiB", gotBig, api.CodeSetupUnreadable)
	}
}

func TestPrepareSeedsDirtyReusesCheckedUntrackedList(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix git test")
	}
	repo := initTestSeedRepo(t)
	if err := os.WriteFile(filepath.Join(repo, "safe.txt"), []byte("ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Simulate an untracked sensitive file appearing after checkAndReportUntracked
	// runs and before collectDirtyIndexInfo runs.
	seeds, err := PrepareSeeds(context.Background(), []string{repo}, "", true, 0, func(p SeedProgress) {
		if p.Kind == SeedProgressUntracked {
			_ = os.WriteFile(filepath.Join(repo, ".env"), []byte("SECRET=1\n"), 0o600)
			_ = os.WriteFile(filepath.Join(repo, "raced.txt"), []byte("late\n"), 0o600)
		}
	})
	if err != nil {
		t.Fatalf("PrepareSeeds(dirty): %v", err)
	}
	defer seeds.Cleanup()

	cloneDir := filepath.Join(t.TempDir(), "clone")
	runGitForSeedTest(t, t.TempDir(), "clone", "-b", "main", seeds.Items[0].BundlePath, cloneDir)
	if _, err := os.Stat(filepath.Join(cloneDir, "safe.txt")); err != nil {
		t.Fatalf("safe.txt missing from dirty bundle: %v", err)
	}
	for _, unexpected := range []string{".env", "raced.txt"} {
		if _, err := os.Stat(filepath.Join(cloneDir, unexpected)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s slipped into dirty bundle bypassing CheckSensitiveLocalPath: err=%v", unexpected, err)
		}
	}
}

func TestInspectGitHeadSetupScriptsSymlinksAndFailClosedErrors(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix symlink and mode test")
	}
	t.Parallel()

	t.Run("symlinked_parent_dir", func(t *testing.T) {
		repo := initTestSeedRepo(t)
		scriptsDir := filepath.Join(repo, "scripts")
		if err := os.MkdirAll(scriptsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(scriptsDir, "setup"), []byte("#!/bin/sh\necho parent-link\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("scripts", filepath.Join(repo, "."+brand.Name)); err != nil {
			t.Fatal(err)
		}
		runGitForSeedTest(t, repo, "add", ".")
		runGitForSeedTest(t, repo, "commit", "-m", "symlink parent")

		got := inspectGitHeadSetupScripts(context.Background(), repo)
		want := sandbox.InspectSetupScriptsContext(context.Background(), repo, repo)
		if got == nil || want == nil || got.ErrorCode != "" || got.Hash != want.Hash {
			t.Fatalf("symlinked parent = %+v, want %+v", got, want)
		}
	})

	t.Run("non_lexical_symlink_and_trailing_space", func(t *testing.T) {
		repo := initTestSeedRepo(t)
		hookDir := filepath.Join(repo, "."+brand.Name)
		if err := os.MkdirAll(hookDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(repo, "sub", "nested"), 0o755); err != nil {
			t.Fatal(err)
		}
		// Track a file inside sub/nested so git records the sub/nested tree in HEAD.
		if err := os.WriteFile(filepath.Join(repo, "sub", "nested", ".keep"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		// Put decoy at .<brand>/real.sh (what lexical path.Clean would hash)
		// and actual target at sub/real.sh (what POSIX resolves via link/..).
		if err := os.WriteFile(filepath.Join(hookDir, "real.sh"), []byte("#!/bin/sh\necho decoy\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "sub", "real.sh"), []byte("#!/bin/sh\necho actual\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../sub/nested", filepath.Join(hookDir, "link")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("link/../real.sh", filepath.Join(hookDir, "setup")); err != nil {
			t.Fatal(err)
		}
		// Resume script symlink with trailing space in target name.
		if err := os.WriteFile(filepath.Join(hookDir, "resume "), []byte("#!/bin/sh\necho space\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("resume ", filepath.Join(hookDir, "resume")); err != nil {
			t.Fatal(err)
		}
		runGitForSeedTest(t, repo, "add", ".")
		runGitForSeedTest(t, repo, "commit", "-m", "non-lexical and trailing space")

		got := inspectGitHeadSetupScripts(context.Background(), repo)
		want := sandbox.InspectSetupScriptsContext(context.Background(), repo, repo)
		if got == nil || want == nil || got.ErrorCode != "" || got.Hash != want.Hash || !got.HasSetup || !got.HasResume {
			t.Fatalf("non-lexical/space symlinks = %+v, want %+v", got, want)
		}
	})

	t.Run("ls_tree_error_fails_closed", func(t *testing.T) {
		notGit := t.TempDir()
		got := inspectGitHeadSetupScripts(context.Background(), notGit)
		if got == nil || got.ErrorCode != api.CodeSetupUnreadable {
			t.Fatalf("inspectGitHeadSetupScripts(non-git) = %+v, want %s", got, api.CodeSetupUnreadable)
		}
	})
}

func TestSeedHelpersPreserveContextCancellation(t *testing.T) {
	repo := initTestSeedRepo(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := hashObjectStdin(ctx, repo, []byte("README.md")); !errors.Is(err, context.Canceled) {
		t.Fatalf("hashObjectStdin(cancelled) = %v, want context.Canceled", err)
	}
	if _, err := createBoundedGitBundle(ctx, repo, repo, "refs/heads/main", filepath.Join(t.TempDir(), "out.bundle"), DefaultSeedMaxBytes, "repo"); !errors.Is(err, context.Canceled) {
		t.Fatalf("createBoundedGitBundle(cancelled) = %v, want context.Canceled", err)
	}
}
