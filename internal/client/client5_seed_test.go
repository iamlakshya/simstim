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

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

func runGitForSeedTest(t *testing.T, dir string, args ...string) string {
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
	return strings.TrimSpace(string(out))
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
