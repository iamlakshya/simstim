package review

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
)

func TestReviewGitFilePropagatesDiffError(t *testing.T) {
	dir, gitRun, write := initTestRepo(t)
	write("a.txt", []byte("line\n"))
	gitRun("add", ".")
	gitRun("commit", "-q", "-m", "base")
	head := gitRun("rev-parse", "HEAD")

	var res Result
	err := reviewGitFile(
		context.Background(),
		dir,
		"0000000000000000000000000000000000000000", // invalid baseRef makes git diff fail
		head,
		"a.txt",
		blobInfo{size: 5, isBlob: true},
		blobInfo{size: 5, isBlob: true},
		Options{Secrets: map[string]string{"API_KEY": "supersecret"}},
		&res,
	)
	if err == nil {
		t.Fatal("reviewGitFile succeeded despite git diff failure, want error")
	}
}

func TestParseAddedLinesStreamBoundsAndLoadRulesError(t *testing.T) {
	// parseAddedLinesStream must capture lines starting with "++ " inside a hunk.
	diff := "diff --git a/f b/f\n--- a/f\n+++ b/f\n@@ -0,0 +1,2 @@\n+++ keep-me\n+normal\n"
	got, err := parseAddedLinesStream(strings.NewReader(diff))
	if err != nil {
		t.Fatalf("parseAddedLinesStream: %v", err)
	}
	if string(got) != "++ keep-me\nnormal\n" {
		t.Fatalf("parseAddedLinesStream = %q, want %q", got, "++ keep-me\nnormal\n")
	}
	// Oversized stream must return a bounded error instead of allocating unbounded memory.
	oversized := io.LimitReader(infiniteReader{'-'}, maxDiffStreamBytes+1024)
	if _, err := parseAddedLinesStream(oversized); err == nil {
		t.Fatal("oversized diff stream succeeded, want limit error")
	}
	// loadRules returns a structured error on bad TOML rather than panicking.
	if _, err := loadRules("not = [valid"); err == nil {
		t.Fatal("loadRules accepted invalid TOML")
	}
	if DefaultSentinelPrefix != brand.GatewayPlaceholderPrefix {
		t.Errorf("DefaultSentinelPrefix = %q, want %q", DefaultSentinelPrefix, brand.GatewayPlaceholderPrefix)
	}
}

type infiniteReader struct{ b byte }

func (r infiniteReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.b
	}
	return len(p), nil
}

func TestReviewGitDiffSHA256EmptyBase(t *testing.T) {
	dir := t.TempDir()
	gitRun := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), "git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	gitRun("init", "-q", "--object-format=sha256", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, ".github", "workflows"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".github", "workflows", "ci.yml"), []byte("name: ci\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun("add", ".")
	gitRun("commit", "-q", "-m", "init sha256")
	headSHA := gitRun("rev-parse", "HEAD")

	for _, headRef := range []string{"HEAD", headSHA} {
		res, err := ReviewGitDiff(context.Background(), dir, "", headRef)
		if err != nil {
			t.Fatalf("ReviewGitDiff(empty base, %q) on SHA-256 repo: %v", headRef, err)
		}
		var foundCI bool
		for _, f := range res.Findings {
			if f.Path == ".github/workflows/ci.yml" && f.Category == "CI" {
				foundCI = true
			}
		}
		if !foundCI {
			t.Fatalf("ReviewGitDiff(%q) missed CI finding: %+v", headRef, res.Findings)
		}
	}
}

func TestReviewGitDiffBoundsLargeGitmodulesCRScan(t *testing.T) {
	oldLimit := maxGitmodulesScanBytes
	maxGitmodulesScanBytes = MaxScanSize + 4096
	t.Cleanup(func() { maxGitmodulesScanBytes = oldLimit })

	dir, gitRun, write := initTestRepo(t)
	write("a.txt", []byte("base\n"))
	gitRun("add", "a.txt")
	gitRun("commit", "-q", "-m", "base")
	base := gitRun("rev-parse", "HEAD")

	// Commit a clean (CR-free) .gitmodules larger than maxGitmodulesScanBytes.
	oversized := bytes.Repeat([]byte("a"), int(maxGitmodulesScanBytes)+8192)
	write(".gitmodules", oversized)
	gitRun("add", ".gitmodules")
	gitRun("commit", "-q", "-m", "oversized gitmodules")
	head := gitRun("rev-parse", "HEAD")

	// Direct scanner must enforce maxGitmodulesScanBytes and return errGitmodulesTooLarge.
	hasCR, err := gitBlobContainsCR(context.Background(), dir, head, ".gitmodules")
	if hasCR || !errors.Is(err, errGitmodulesTooLarge) {
		t.Fatalf("gitBlobContainsCR = (%v, %v), want (false, errGitmodulesTooLarge)", hasCR, err)
	}

	// ReviewGitDiff must fail closed with a HardStop gitmodules_cr finding.
	res, err := ReviewGitDiff(context.Background(), dir, base, head)
	if err != nil {
		t.Fatalf("ReviewGitDiff: %v", err)
	}
	hard, ok := res.HardBlocked()
	if !ok || hard.Path != ".gitmodules" || hard.Category != "gitmodules_cr" {
		t.Fatalf("oversized .gitmodules HardBlocked = (%+v, %v), findings=%+v", hard, ok, res.Findings)
	}
}
