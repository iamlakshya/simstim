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

func TestCheckPath(t *testing.T) {
	flagged := map[string]string{
		".githooks/pre-commit":            "git",
		"sub/.githooks":                   "git",
		".husky/pre-push":                 "git",
		".gitmodules":                     "git",
		".gitattributes":                  "git",
		".github/workflows/ci.yml":        "CI",
		"sub/.github/workflows/build.yml": "CI",
		".gitlab-ci.yml":                  "CI",
		".circleci/config.yml":            "CI",
		"azure-pipelines.yml":             "CI",
		"Jenkinsfile":                     "CI",
		"package.json":                    "build and install",
		"web/package.json":                "build and install",
		"Makefile":                        "build and install",
		"setup.py":                        "build and install",
		"build.rs":                        "build and install",
		"pyproject.toml":                  "build and install",
		".claude/settings.json":           "agent project files",
		"CLAUDE.md":                       "agent project files",
		"AGENTS.md":                       "agent project files",
		".mcp.json":                       "agent project files",
		".codex/config.toml":              "agent project files",
		".opencode/config.json":           "agent project files",
		"opencode.json":                   "agent project files",
		".gemini/settings.json":           "agent project files",
		"GEMINI.md":                       "agent project files",
		".cursor/rules.md":                "agent project files",
		".cursorrules":                    "agent project files",
		".aider.conf.yml":                 "agent project files",
		".goosehints":                     "agent project files",
		".vscode/tasks.json":              "editor and shell",
		".vscode/settings.json":           "editor and shell",
		".idea/workspace.xml":             "editor and shell",
		".envrc":                          "editor and shell",
		"sub/.ENVRC":                      "editor and shell",
		".npmrc":                          "registry config",
		".yarnrc.yml":                     "registry config",
		"pip.conf":                        "registry config",
		".cargo/config.toml":              "registry config",
		"." + brand.Name + "/setup":       "this tool",
	}
	for p, want := range flagged {
		cat, ok, err := CheckPath(p)
		if err != nil {
			t.Fatalf("CheckPath(%q) error = %v", p, err)
		}
		if !ok || cat != want {
			t.Errorf("CheckPath(%q) = (%q, %v), want (%q, true)", p, cat, ok, want)
		}
	}
	safe := []string{
		"main.go",
		"README.md",
		"src/app.ts",
		"docs/guide.md",
		"notes.txt",
		".gitignore",
	}
	for _, p := range safe {
		cat, ok, err := CheckPath(p)
		if err != nil {
			t.Fatalf("CheckPath(%q) error = %v", p, err)
		}
		if ok {
			t.Errorf("CheckPath(%q) = (%q, true), want false", p, cat)
		}
	}
	wantErr := errors.New("broken rules")
	if _, _, err := checkPathFrom(".envrc", func() ([]ruleGroup, error) { return nil, wantErr }); !errors.Is(err, wantErr) {
		t.Fatalf("checkPathFrom error = %v, want %v", err, wantErr)
	}
}

func TestCheckHiddenText(t *testing.T) {
	if CheckHiddenText([]byte("plain ASCII\twith\nnewlines\r\nand café 日本語")) {
		t.Error("plain text flagged as hidden")
	}
	if CheckHiddenText([]byte{0x00, 0x01, 0x02, 0xff}) {
		t.Error("binary control bytes flagged as hidden text")
	}
	for name, sample := range map[string]string{
		"bidi_rlo":          "ok\u202eevil",
		"zwsp":              "ok\u200bevil",
		"bom":               "\ufeffhello",
		"tag_char":          "hi" + string(rune(0xE0041)),
		"bidi_lri":          "x\u2066y",
		"word_joiner":       "a\u2060b",
		"variation_sel_16":  "a\ufe0fb",
		"variation_sel_sup": "a" + string(rune(0xE0100)) + "b",
	} {
		if !CheckHiddenText([]byte(sample)) {
			t.Errorf("%s (%q) was not flagged", name, sample)
		}
	}
}

func TestCheckGitmodulesCR(t *testing.T) {
	if CheckGitmodulesCR([]byte("[submodule \"a\"]\n\tpath = a\n\turl = https://example.com/a\n")) {
		t.Error("clean .gitmodules flagged")
	}
	if !CheckGitmodulesCR([]byte("[submodule \"a\"]\r\n\tpath = a\r\n")) {
		t.Error("CR in .gitmodules was not flagged")
	}
}

func TestCheckPackageJSONScripts(t *testing.T) {
	base := []byte(`{"name":"a","scripts":{"test":"go test"}}`)
	sameScripts := []byte(`{"name":"a","version":"1.0.0","scripts":{"test":"go test"}}`)
	diffScripts := []byte(`{"name":"a","scripts":{"test":"go test","postinstall":"evil"}}`)
	noScripts := []byte(`{"name":"a"}`)
	if CheckPackageJSONScripts(base, sameScripts) {
		t.Error("unchanged scripts flagged")
	}
	if CheckPackageJSONScripts(noScripts, noScripts) {
		t.Error("missing scripts flagged")
	}
	if !CheckPackageJSONScripts(base, diffScripts) {
		t.Error("added postinstall script was not flagged")
	}
	if !CheckPackageJSONScripts(nil, base) {
		t.Error("new package.json with scripts was not flagged")
	}
}

func TestReviewGitDiff(t *testing.T) {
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
	gitRun("init", "-q", "-b", "main")
	write := func(rel string, data []byte) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a.txt", []byte("hello\n"))
	write("package.json", []byte(`{"name":"x","scripts":{"test":"ok"}}`))
	gitRun("add", ".")
	gitRun("commit", "-q", "-m", "base")
	base := gitRun("rev-parse", "HEAD")

	// Clean change plus package.json version bump (scripts unchanged) => no findings.
	write("a.txt", []byte("hello world\n"))
	write("package.json", []byte(`{"name":"x","version":"2","scripts":{"test":"ok"}}`))
	gitRun("add", ".")
	gitRun("commit", "-q", "-m", "clean")
	cleanHead := gitRun("rev-parse", "HEAD")

	res, err := ReviewGitDiff(context.Background(), dir, base, cleanHead)
	if err != nil {
		t.Fatal(err)
	}
	if res.Flagged() {
		t.Fatalf("clean diff flagged: %+v", res.Findings)
	}

	// Flagged workflow, hidden text, .gitmodules with CR, and a >1 MiB file.
	write(".github/workflows/ci.yml", []byte("name: ci\n"))
	write("hidden.txt", []byte("ok\u202eevil\n"))
	write(".gitmodules", []byte("[submodule \"x\"]\r\n\tpath = x\r\n"))
	write("big.bin", make([]byte, MaxScanSize+10))
	gitRun("add", ".")
	gitRun("commit", "-q", "-m", "risky")
	riskyHead := gitRun("rev-parse", "HEAD")

	res, err = ReviewGitDiff(context.Background(), dir, cleanHead, riskyHead)
	if err != nil {
		t.Fatal(err)
	}
	if _, hard := res.HardBlocked(); !hard {
		t.Errorf("expected hard block for .gitmodules CR, got %+v", res.Findings)
	}
	cats := map[string]bool{}
	for _, f := range res.Findings {
		cats[f.Category] = true
	}
	for _, want := range []string{"CI", "hidden text", "gitmodules_cr", "large"} {
		if !cats[want] {
			t.Errorf("missing category %q in %+v", want, res.Findings)
		}
	}

	// Regression for CVE-2025-48384 on >1 MiB .gitmodules: carriage return
	// placed past MaxScanSize must still trigger the hard stop.
	bigGM := make([]byte, MaxScanSize+2048)
	for i := range bigGM {
		bigGM[i] = 'a'
	}
	bigGM[MaxScanSize+1024] = '\r'
	write(".gitmodules", bigGM)
	gitRun("add", ".gitmodules")
	gitRun("commit", "-q", "-m", "large gitmodules with CR")
	largeGMHead := gitRun("rev-parse", "HEAD")

	res, err = ReviewGitDiff(context.Background(), dir, riskyHead, largeGMHead)
	if err != nil {
		t.Fatal(err)
	}
	if hard, ok := res.HardBlocked(); !ok || hard.Category != "gitmodules_cr" {
		t.Fatalf("expected hard block on >1 MiB .gitmodules with CR, got %+v", res.Findings)
	}

	// Secret value and gateway sentinel detection in added lines (value never printed).
	const secretVal = "sk-ant-super-secret-value-987654321"
	write("leak.txt", []byte("token="+secretVal+"\n"))
	write("sentinel.txt", []byte("key="+DefaultSentinelPrefix+"abc123\n"))
	gitRun("add", "leak.txt", "sentinel.txt")
	gitRun("commit", "-q", "-m", "secret and sentinel leak")
	leakHead := gitRun("rev-parse", "HEAD")

	res, err = ReviewGitDiffWithOptions(context.Background(), dir, largeGMHead, leakHead, Options{
		Secrets: map[string]string{
			"ANTHROPIC_API_KEY": secretVal,
			"SHORT":             "ab", // ignored (< 4 chars)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	summary := res.Summary()
	if strings.Contains(summary, secretVal) {
		t.Fatalf("review summary leaked secret value: %q", summary)
	}
	var sawSecret, sawSentinel bool
	for _, f := range res.Findings {
		if strings.Contains(f.Detail, secretVal) || strings.Contains(f.Path, secretVal) {
			t.Fatalf("finding leaked secret value: %+v", f)
		}
		if f.Path == "leak.txt" && f.Category == "secrets" && f.Detail == "contains secret ANTHROPIC_API_KEY" {
			sawSecret = true
		}
		if f.Path == "sentinel.txt" && f.Category == "secrets" && f.Detail == "contains a session sentinel" {
			sawSentinel = true
		}
	}
	if !sawSecret || !sawSentinel {
		t.Fatalf("expected both secret and sentinel findings, got %+v", res.Findings)
	}
}

func initTestRepo(t *testing.T) (dir string, gitRun func(...string) string, write func(string, []byte)) {
	t.Helper()
	dir = t.TempDir()
	gitRun = func(args ...string) string {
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
	write = func(rel string, data []byte) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gitRun("init", "-q", "-b", "main")
	return dir, gitRun, write
}

func TestReviewGitDiffSubdirectoryAndDiffEdgeCases(t *testing.T) {
	dir, gitRun, write := initTestRepo(t)
	// Enable forced colour to ensure review disables colour in diffs.
	gitRun("config", "color.ui", "always")

	const secretVal = "MYSECRETTOKEN12345"
	write("sub/keep.txt", []byte("base\n"))
	write("note.txt", []byte("line1\n"))
	write("bin.dat", []byte("old\x00line\n"))
	write(".gitattributes", []byte("*.dat -diff\n"))
	write("star*file.txt", []byte("before\n"))
	gitRun("add", ".")
	gitRun("commit", "-q", "-m", "base")
	base := gitRun("rev-parse", "HEAD")

	// Commit changes exercising:
	// - subdirectory review (CI workflow, .gitmodules CR, nested secret)
	// - color.ui=always + added line beginning with "++ " (patch prefix "+++ ")
	// - modified binary file (NUL byte + .gitattributes -diff) with secret + hidden text
	// - filename containing glob metacharacter '*'
	write(".github/workflows/ci.yml", []byte("name: ci\n"))
	write(".gitmodules", []byte("[submodule \"x\"]\r\n\tpath = x\r\n"))
	write("sub/leak.txt", []byte("token="+secretVal+"\n"))
	write("note.txt", []byte("line1\n++ "+secretVal+" \u202e\n"))
	write("bin.dat", []byte("old\x00line\nnew\x00"+secretVal+"\u200b\n"))
	write("star*file.txt", []byte("before\n"+secretVal+"\n"))
	gitRun("add", ".")
	gitRun("commit", "-q", "-m", "edge cases")
	head := gitRun("rev-parse", "HEAD")

	// Run from a subdirectory, not the repo root.
	subDir := filepath.Join(dir, "sub")
	res, err := ReviewGitDiffWithOptions(context.Background(), subDir, base, head, Options{
		Secrets: map[string]string{"TOK": secretVal},
	})
	if err != nil {
		t.Fatalf("ReviewGitDiffWithOptions from subdir: %v", err)
	}
	if _, hard := res.HardBlocked(); !hard {
		t.Fatalf("expected .gitmodules hard block from subdir, got %+v", res.Findings)
	}
	has := func(filePath, category string) bool {
		for _, f := range res.Findings {
			if f.Path == filePath && f.Category == category {
				return true
			}
		}
		return false
	}
	for _, want := range [][2]string{
		{".github/workflows/ci.yml", "CI"},
		{".gitmodules", "gitmodules_cr"},
		{"sub/leak.txt", "secrets"},
		{"note.txt", "secrets"},
		{"note.txt", "hidden text"},
		{"bin.dat", "secrets"},
		{"bin.dat", "hidden text"},
		{"star*file.txt", "secrets"},
	} {
		if !has(want[0], want[1]) {
			t.Errorf("missing finding (%q, %q) in %+v", want[0], want[1], res.Findings)
		}
	}
}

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

func TestReviewGitDiffLargeFlaggedFileAndLargePreimage(t *testing.T) {
	dir, gitRun, write := initTestRepo(t)
	huge := bytes.Repeat([]byte("a"), MaxScanSize+512<<10)
	write("shrunk.txt", huge)
	write("package.json", append([]byte(`{"name":"x","scripts":{"test":"ok"},"pad":"`), append(bytes.Repeat([]byte("z"), MaxScanSize+1024), []byte(`"}`)...)...))
	gitRun("add", ".")
	gitRun("commit", "-q", "-m", "large base")
	base := gitRun("rev-parse", "HEAD")

	// Shrink both files below MaxScanSize and add a large workflow file.
	const secretVal = "SHRUNKSECRET987654"
	write("shrunk.txt", []byte("small "+secretVal+"\n"))
	write("package.json", []byte(`{"name":"x","scripts":{"test":"ok"}}`))
	write(".github/workflows/big.yml", bytes.Repeat([]byte("#\n"), MaxScanSize/2+100))
	gitRun("add", ".")
	gitRun("commit", "-q", "-m", "shrink and large workflow")
	head := gitRun("rev-parse", "HEAD")

	res, err := ReviewGitDiffWithOptions(context.Background(), dir, base, head, Options{
		Secrets: map[string]string{"TOK": secretVal},
	})
	if err != nil {
		t.Fatalf("ReviewGitDiffWithOptions: %v", err)
	}
	has := func(filePath, category string) bool {
		for _, f := range res.Findings {
			if f.Path == filePath && f.Category == category {
				return true
			}
		}
		return false
	}
	// Large workflow must keep its CI category alongside "large".
	if !has(".github/workflows/big.yml", "CI") || !has(".github/workflows/big.yml", "large") {
		t.Errorf("large workflow missing CI or large finding: %+v", res.Findings)
	}
	// Shrunk >MaxScanSize package.json base fails closed without reading >MaxScanSize.
	if !has("package.json", "build and install") {
		t.Errorf("oversized base package.json was not flagged fail-closed: %+v", res.Findings)
	}
	// Shrunk >MaxScanSize file still catches secrets in the small new blob.
	if !has("shrunk.txt", "secrets") {
		t.Errorf("shrunk file missed secret finding: %+v", res.Findings)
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

func TestReviewGitDiffFlagsGitlinkAtFlaggedPath(t *testing.T) {
	dir, gitRun, write := initTestRepo(t)
	write("a.txt", []byte("base\n"))
	gitRun("add", "a.txt")
	gitRun("commit", "-q", "-m", "base")
	base := gitRun("rev-parse", "HEAD")

	// Add a 160000 gitlink entry at a flagged path without touching .gitmodules.
	gitRun("update-index", "--add", "--cacheinfo", "160000,"+base+",.githooks")
	gitRun("commit", "-q", "-m", "add gitlink at .githooks")
	head := gitRun("rev-parse", "HEAD")

	res, err := ReviewGitDiff(context.Background(), dir, base, head)
	if err != nil {
		t.Fatalf("ReviewGitDiff: %v", err)
	}
	var found bool
	for _, f := range res.Findings {
		if f.Path == ".githooks" && f.Category == "git" {
			found = true
		}
	}
	if !found {
		t.Fatalf("gitlink at .githooks was not flagged: %+v", res.Findings)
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
