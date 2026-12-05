package guest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/gitbundle"
	"github.com/iamlakshya/simstim/internal/link"
)

func initBundleTestRepo(t *testing.T, blobBytes int) (repoDir, head string) {
	t.Helper()
	gitBin, err := findGuestGit()
	if err != nil {
		t.Skip("git not installed")
	}
	runGit := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command(gitBin, append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.invalid",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.invalid",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	repoDir = t.TempDir()
	runGit(repoDir, "init", "-b", "main")
	payload := make([]byte, blobBytes)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "blob.bin"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(repoDir, "add", "blob.bin")
	runGit(repoDir, "commit", "-m", "initial")
	return repoDir, runGit(repoDir, "rev-parse", "HEAD")
}

func TestManagedGitBoundsStdoutAndStderr(t *testing.T) {
	repoDir, _ := initBundleTestRepo(t, 4096)

	oldLimit := managedGitStdoutLimit
	managedGitStdoutLimit = 64
	t.Cleanup(func() { managedGitStdoutLimit = oldLimit })

	r := &runner{
		runDir:  t.TempDir(),
		managed: map[int]struct{}{},
	}
	_, err := r.runManagedGit(context.Background(), repoDir, os.Environ(), "log", "--stat", "-p")
	if err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("runManagedGit with 64-byte stdout cap = %v, want limit error", err)
	}

	cw := &cappedDiscardWriter{limit: 16}
	n, werr := cw.Write([]byte("0123456789abcdefOVERFLOW"))
	if werr != nil || n != 24 {
		t.Fatalf("cappedDiscardWriter.Write = (%d, %v), want (24, nil)", n, werr)
	}
	if cw.String() != "0123456789abcdef" {
		t.Fatalf("cappedDiscardWriter = %q, want 16-byte prefix", cw.String())
	}
}

func TestServeBundleStopsBeforeWritingOversizedBundle(t *testing.T) {
	repoDir, _ := initBundleTestRepo(t, 256<<10)
	runDir := t.TempDir()

	r := &runner{
		runDir:  runDir,
		managed: map[int]struct{}{},
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	guestSess := link.New(c1, link.Guest, link.Options{})
	supSess := link.New(c2, link.Supervisor, link.Options{})
	defer guestSess.Close()
	defer supSess.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		st, err := guestSess.Accept(ctx)
		if err != nil {
			return
		}
		r.serveBundle(ctx, st)
	}()

	const limit = 1024
	st, err := supSess.Open(ctx, link.KindBundle, BundleHeader{
		Dir:      "out",
		WorkDir:  repoDir,
		MaxBytes: limit,
	})
	if err != nil {
		t.Fatalf("open bundle stream: %v", err)
	}
	defer st.Close()

	line, err := bufio.NewReader(st).ReadBytes('\n')
	if err != nil {
		t.Fatalf("read bundle header: %v", err)
	}
	var hdr api.PullBundleHeader
	if err := json.Unmarshal(line, &hdr); err != nil {
		t.Fatalf("unmarshal bundle header: %v", err)
	}
	if hdr.Error == nil || hdr.Error.Code != "pull_too_big" {
		t.Fatalf("bundle header = %+v, want pull_too_big error", hdr)
	}
	<-done

	entries, err := os.ReadDir(runDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "pull-") {
			t.Errorf("leftover temp bundle file in runDir: %s", e.Name())
		}
	}

	// Verify LimitedCancelWriter never lets more than limit bytes hit disk.
	var dst bytes.Buffer
	cancelled := false
	lw := &gitbundle.LimitedCancelWriter{
		W:         &dst,
		Limit:     limit,
		OnExceed:  func() { cancelled = true },
		ExceedErr: errBundleTooBig,
	}
	if _, err := lw.Write(make([]byte, 600)); err != nil {
		t.Fatalf("first write: %v", err)
	}
	if _, err := lw.Write(make([]byte, 600)); !errors.Is(err, errBundleTooBig) {
		t.Fatalf("second write = %v, want errBundleTooBig", err)
	}
	if !cancelled || dst.Len() > limit {
		t.Fatalf("cancelled=%v written=%d (limit=%d)", cancelled, dst.Len(), limit)
	}
}

func TestServeBundleTimeoutUnblocksStalledStream(t *testing.T) {
	repoDir, _ := initBundleTestRepo(t, 128<<10)
	runDir := t.TempDir()

	// Add an untracked dirty file so IncludeDirty creates a snapshot ref that
	// must also be cleaned up when the bundle transfer times out.
	if err := os.WriteFile(filepath.Join(repoDir, "dirty.txt"), []byte("dirty\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	oldTimeout := bundleTimeout
	bundleTimeout = 150 * time.Millisecond
	t.Cleanup(func() { bundleTimeout = oldTimeout })

	r := &runner{
		runDir:  runDir,
		managed: map[int]struct{}{},
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	guestSess := link.New(c1, link.Guest, link.Options{Window: 16 << 10})
	supSess := link.New(c2, link.Supervisor, link.Options{Window: 16 << 10})
	defer guestSess.Close()
	defer supSess.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		st, err := guestSess.Accept(context.Background())
		if err != nil {
			return
		}
		// Parent ctx has no deadline; only bctx (bundleTimeout) expires.
		r.serveBundle(context.Background(), st)
	}()

	// Open the bundle stream and intentionally never read from it so the
	// 16 KiB flow-control window fills and st.Write blocks.
	st, err := supSess.Open(context.Background(), link.KindBundle, BundleHeader{
		Dir:          "out",
		WorkDir:      repoDir,
		IncludeDirty: true,
	})
	if err != nil {
		t.Fatalf("open bundle stream: %v", err)
	}
	defer st.Close()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("serveBundle hung past bundleTimeout with stalled peer")
	}

	// Verify temporary snapshot refs and bundle files were cleaned up.
	gitBin, _ := findGuestGit()
	out, err := exec.Command(gitBin, "-C", repoDir, "for-each-ref", "refs/"+brand.Name+"/").Output()
	if err != nil {
		t.Fatalf("for-each-ref: %v", err)
	}
	if strings.TrimSpace(string(out)) != "" {
		t.Fatalf("leftover snapshot ref after bundle timeout: %q", string(out))
	}
}

func TestFindGuestGitUnifiedWithoutPATH(t *testing.T) {
	if _, err := findGuestGit(); err != nil {
		t.Skip("git not installed")
	}
	repoDir, head := initBundleTestRepo(t, 64)
	gitBin, _ := findGuestGit()
	parentID := "abcd2345"
	childID := "efgh6723"
	parentBranch := brand.Name + "/" + parentID + "/work"
	cmd := exec.Command(gitBin, "-C", repoDir, "checkout", "-b", parentBranch)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("checkout %s: %v\n%s", parentBranch, err, out)
	}

	// Clear PATH so only fallback paths (/usr/bin/git etc.) can succeed.
	t.Setenv("PATH", "")
	if _, err := findGuestGit(); err != nil {
		t.Skip("git not installed at standard fallback paths")
	}

	r := &runner{
		runDir:  t.TempDir(),
		baseCwd: repoDir,
		managed: map[int]struct{}{},
	}
	refs := r.collectRefs(context.Background(), "")
	if refs[parentBranch] != head {
		t.Fatalf("collectRefs with empty PATH = %+v, want %s=%s", refs, parentBranch, head)
	}
	if err := r.renameForkBranches(context.Background(), StartReq{
		Session:        childID,
		ForkFromID:     parentID,
		WorkspaceGuest: repoDir,
		Cwd:            repoDir,
	}, os.Environ()); err != nil {
		t.Fatalf("renameForkBranches with empty PATH: %v", err)
	}
	refsAfter := r.collectRefs(context.Background(), "")
	wantChild := brand.Name + "/" + childID + "/work"
	if refsAfter[wantChild] != head {
		t.Fatalf("refs after renameForkBranches with empty PATH = %+v, want %s=%s", refsAfter, wantChild, head)
	}
}

func TestInspectGuestRepoPropagatesGitStatusError(t *testing.T) {
	if _, err := findGuestGit(); err != nil {
		t.Skip("git not installed")
	}
	repoDir, _ := initBundleTestRepo(t, 64)
	// Corrupt .git/index so `git status --porcelain` exits non-zero while
	// `git rev-parse --show-toplevel` still succeeds.
	if err := os.WriteFile(filepath.Join(repoDir, ".git", "index"), []byte("corrupt-index"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &runner{runDir: t.TempDir()}
	_, code, msg, _ := r.inspectGuestRepo(context.Background(), repoDir, os.Environ(), true)
	if code != "git" || msg == "" {
		t.Fatalf("inspectGuestRepo(corrupt index) = (code=%q, msg=%q), want code=\"git\"", code, msg)
	}

	// A cancelled context or non-exit-1 HEAD failure must not be misclassified as unborn.
	cleanRepo, _ := initBundleTestRepo(t, 64)
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if st, ccode, _, _ := r.inspectGuestRepo(cctx, cleanRepo, os.Environ(), true); ccode == "" || st.unborn {
		t.Fatalf("inspectGuestRepo(cancelled ctx) = (state=%+v, code=%q), want error and unborn=false", st, ccode)
	}
	if err := os.Chmod(filepath.Join(cleanRepo, ".git", "HEAD"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(cleanRepo, ".git", "HEAD"), 0o600) })
	if os.Geteuid() != 0 {
		if st, ccode, _, _ := r.inspectGuestRepo(context.Background(), cleanRepo, os.Environ(), true); ccode == "" || st.unborn {
			t.Fatalf("inspectGuestRepo(unreadable HEAD) = (state=%+v, code=%q), want error and unborn=false", st, ccode)
		}
	}

	// Unborn repository (no commits yet) still resolves cleanly with unborn=true
	// when allowDetached is set, while corrupt HEAD or corrupt branch ref must
	// return an error instead of reporting unborn.
	unbornDir := t.TempDir()
	gitBin, _ := findGuestGit()
	if out, err := exec.Command(gitBin, "-C", unbornDir, "init", "-b", "main").CombinedOutput(); err != nil {
		t.Fatalf("git init unborn: %v\n%s", err, out)
	}
	stUnborn, code, msg, _ := r.inspectGuestRepo(context.Background(), unbornDir, os.Environ(), true)
	if code != "" || !stUnborn.unborn || stUnborn.repo == nil || stUnborn.repo.Branch != "main" {
		t.Fatalf("inspectGuestRepo(unborn) = (unborn=%v repo=%+v code=%q msg=%q), want unborn main", stUnborn.unborn, stUnborn.repo, code, msg)
	}
	if err := os.WriteFile(filepath.Join(unbornDir, ".git", "HEAD"), []byte("corrupt-head-not-a-ref\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, code, msg, _ = r.inspectGuestRepo(context.Background(), unbornDir, os.Environ(), true)
	if code != "git" && code != "not_a_repo" {
		t.Fatalf("inspectGuestRepo(corrupt HEAD) = (code=%q, msg=%q), want error", code, msg)
	}
	// Replace .git/refs/heads/main with a corrupt loose ref so rev-parse --verify HEAD exits 128.
	corruptRepo, _ := initBundleTestRepo(t, 64)
	if err := os.WriteFile(filepath.Join(corruptRepo, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(corruptRepo, ".git", "refs", "heads", "main"), []byte("not-a-sha\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, code, msg, _ = r.inspectGuestRepo(context.Background(), corruptRepo, os.Environ(), true)
	if code != "git" {
		t.Fatalf("inspectGuestRepo(corrupt branch ref) = (code=%q, msg=%q), want code=\"git\"", code, msg)
	}

	// Verify last-match env lookup semantics across envPath and guestExecShell.
	dupEnv := []string{"PATH=/first", "PATH=/second", "SHELL=/no-such-shell", "SHELL=/bin/sh"}
	if got := envPath(dupEnv); got != "/second" {
		t.Errorf("envPath(dup) = %q, want /second", got)
	}
	if got := guestExecShell(dupEnv); got != "/bin/sh" {
		t.Errorf("guestExecShell(dup) = %q, want /bin/sh", got)
	}
}
