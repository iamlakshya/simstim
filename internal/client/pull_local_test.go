package client

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

func TestCheckPullMode(t *testing.T) {
	for _, tc := range []struct {
		in, want string
	}{
		{"", api.PullModeAsk},
		{"ask", api.PullModeAsk},
		{"AUTO", api.PullModeAuto},
		{" never", api.PullModeNever},
	} {
		got, err := CheckPullMode(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("CheckPullMode(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
	_, err := CheckPullMode("always")
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "bad_value" || ue.Kind != KindUsage || ue.Hint == "" {
		t.Fatalf("CheckPullMode(always) = %#v, want usage bad_value with hint", err)
	}
}

func TestDefaultPullBranch(t *testing.T) {
	cases := []struct {
		name, id, want string
	}{
		{"auth-fix", "abcd2345", brand.Name + "/auth-fix"},
		{"my app / v2", "abcd2345", brand.Name + "/my-app-v2"},
		{"..weird.lock", "abcd2345", brand.Name + "/weird"},
		{"", "abcd2345", brand.Name + "/abcd2345"},
		{"///", "///", brand.Name + "/session"},
	}
	for _, tc := range cases {
		if got := DefaultPullBranch(tc.name, tc.id); got != tc.want {
			t.Errorf("DefaultPullBranch(%q, %q) = %q, want %q", tc.name, tc.id, got, tc.want)
		}
	}
}

type fakeDirtyBundleTransport struct {
	repoDir string
	branch  string
}

func (f *fakeDirtyBundleTransport) Run(context.Context, string, io.Reader) ([]byte, error) {
	return nil, errors.New("unused")
}
func (f *fakeDirtyBundleTransport) ReachHint() string { return "check host" }

func (f *fakeDirtyBundleTransport) Start(ctx context.Context, _ string) (Proc, error) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	p := &bundleProc{inR: inR, inW: inW, outR: outR, outW: outW, done: make(chan error, 1)}
	go func() {
		defer outW.Close()
		var req api.PullBundleArgs
		_ = json.NewDecoder(inR).Decode(&req)

		gitEnv := append(os.Environ(),
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid",
		)
		gitOut := func(extraEnv []string, args ...string) (string, error) {
			cmd := exec.CommandContext(ctx, "git", append([]string{"-C", f.repoDir}, args...)...)
			env := make([]string, 0, len(gitEnv)+len(extraEnv))
			env = append(env, gitEnv...)
			env = append(env, extraEnv...)
			cmd.Env = env
			b, err := cmd.CombinedOutput()
			return strings.TrimSpace(string(b)), err
		}

		commitHead, _ := gitOut(nil, "rev-parse", "HEAD")
		porcelain, _ := gitOut(nil, "status", "--porcelain")
		dirtyCount := 0
		if porcelain != "" {
			dirtyCount = len(strings.Split(porcelain, "\n"))
		}
		commits := 0
		if req.Base != "" && req.Base != commitHead {
			if cnt, err := gitOut(nil, "rev-list", "--count", req.Base+"..HEAD"); err == nil && cnt != "" {
				for _, r := range cnt {
					if r >= '0' && r <= '9' {
						commits = commits*10 + int(r-'0')
					}
				}
			}
		} else if req.Base == "" {
			commits = 1
		}

		head := commitHead
		bundleRef := "refs/heads/" + f.branch
		hasDirty := false
		var tempRef string
		if req.IncludeDirty && dirtyCount > 0 {
			tmpIdx := filepath.Join(f.repoDir, ".git", "tmp-pull-idx")
			defer os.Remove(tmpIdx)
			idxEnv := []string{"GIT_INDEX_FILE=" + tmpIdx}
			_, _ = gitOut(idxEnv, "read-tree", "HEAD")
			_, _ = gitOut(idxEnv, "add", "-A")
			tree, _ := gitOut(idxEnv, "write-tree")
			headTree, _ := gitOut(nil, "rev-parse", "HEAD^{tree}")
			if tree != "" && tree != headTree {
				snap, err := gitOut(nil, "commit-tree", tree, "-p", commitHead, "-m", "Uncommitted session changes")
				if err != nil {
					p.done <- err
					return
				}
				head = snap
				hasDirty = true
				tempRef = "refs/" + brand.Name + "/test-snap"
				bundleRef = tempRef
				_, _ = gitOut(nil, "update-ref", tempRef, snap)
				defer func() { _, _ = gitOut(nil, "update-ref", "-d", tempRef) }()
			}
		}

		empty := commits == 0 && !hasDirty
		if req.ProbeOnly || empty {
			hdr := api.PullBundleHeader{
				Repo:       &api.RepoInfo{Root: f.repoDir, Main: f.repoDir, Branch: f.branch, Dirty: dirtyCount},
				Head:       head,
				CommitHead: commitHead,
				BundleRef:  bundleRef,
				Commits:    commits,
				HasDirty:   hasDirty,
				Empty:      empty,
			}
			b, _ := json.Marshal(hdr)
			_, _ = outW.Write(append(b, '\n'))
			p.done <- nil
			return
		}

		tmp := filepath.Join(f.repoDir, ".git", "test-dirty.bundle")
		args := []string{"bundle", "create", tmp, bundleRef}
		if req.Base != "" && !req.Full {
			if _, err := gitOut(nil, "merge-base", "--is-ancestor", req.Base, bundleRef); err == nil {
				args = append(args, "^"+req.Base)
			}
		}
		if _, err := gitOut(nil, args...); err != nil {
			p.done <- err
			return
		}
		data, err := os.ReadFile(tmp)
		_ = os.Remove(tmp)
		if err != nil {
			p.done <- err
			return
		}
		hdr := api.PullBundleHeader{
			Repo:       &api.RepoInfo{Root: f.repoDir, Main: f.repoDir, Branch: f.branch, Dirty: dirtyCount},
			Head:       head,
			CommitHead: commitHead,
			BundleRef:  bundleRef,
			Commits:    commits,
			HasDirty:   hasDirty,
			Full:       len(args) == 4,
			Size:       int64(len(data)),
		}
		b, _ := json.Marshal(hdr)
		_, _ = outW.Write(append(b, '\n'))
		_, _ = outW.Write(data)
		p.done <- nil
	}()
	return p, nil
}

func TestPullBundleIncludeDirtyProbeAndQuarantineForce(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	gitc := func(dir string, args ...string) string {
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

	remote := t.TempDir()
	gitc(remote, "init", "-q", "-b", "main")
	gitc(remote, "config", "core.autocrlf", "false")
	_ = os.WriteFile(filepath.Join(remote, "a.txt"), []byte("v1\n"), 0o600)
	gitc(remote, "add", "a.txt")
	gitc(remote, "commit", "-q", "-m", "base")

	local := t.TempDir()
	gitc(local, "clone", "-q", "-c", "core.autocrlf=false", remote, ".")

	// Add 1 commit + 1 dirty edit + 1 untracked file on remote.
	_ = os.WriteFile(filepath.Join(remote, "committed.txt"), []byte("c1\n"), 0o600)
	gitc(remote, "add", "committed.txt")
	gitc(remote, "commit", "-q", "-m", "remote commit")
	_ = os.WriteFile(filepath.Join(remote, "a.txt"), []byte("dirty-v2\n"), 0o600)
	_ = os.WriteFile(filepath.Join(remote, "untracked.txt"), []byte("new-file\n"), 0o600)

	tr := &fakeDirtyBundleTransport{repoDir: remote, branch: "main"}
	h := Host{Name: "box"}
	s := &Session{ID: "abcd2345", Name: "my-app"}
	branch := DefaultPullBranch(s.Name, s.ID)

	// 1. Probe reports 1 commit + dirty changes without writing local refs.
	probe, err := ProbePullBundleOn(context.Background(), tr, h, s, PullBundleOptions{
		LocalRepo:    local,
		Into:         branch,
		IncludeDirty: true,
	})
	if err != nil {
		t.Fatalf("ProbePullBundleOn: %v", err)
	}
	if probe.NothingNew || probe.Commits != 1 || !probe.HasDirty || probe.Dirty != 2 {
		t.Fatalf("probe = %+v, want commits=1 hasDirty=true dirty=2", probe)
	}

	// 2. PullBundleOn brings both commit and uncommitted work into <brand>/my-app
	// while leaving local working tree untouched.
	res, err := PullBundleOn(context.Background(), tr, h, s, PullBundleOptions{
		LocalRepo:                  local,
		Into:                       branch,
		IncludeDirty:               true,
		AllowForceIfLastQuarantine: true,
	})
	if err != nil {
		t.Fatalf("PullBundleOn first: %v", err)
	}
	if !res.HasDirty || res.Into != branch {
		t.Fatalf("first pull res = %+v", res)
	}
	if got := gitc(local, "show", branch+":a.txt"); got != "dirty-v2" {
		t.Fatalf("branch a.txt = %q, want dirty-v2", got)
	}
	if got := gitc(local, "show", branch+":untracked.txt"); got != "new-file" {
		t.Fatalf("branch untracked.txt = %q, want new-file", got)
	}
	if got, _ := os.ReadFile(filepath.Join(local, "a.txt")); string(got) != "v1\n" {
		t.Fatalf("laptop working tree modified: a.txt = %q", got)
	}

	// 3. Another dirty edit creates a new snapshot commit (non-FF relative to old
	// snapshot); AllowForceIfLastQuarantine safely replaces <brand>/my-app.
	_ = os.WriteFile(filepath.Join(remote, "a.txt"), []byte("dirty-v3\n"), 0o600)
	res2, err := PullBundleOn(context.Background(), tr, h, s, PullBundleOptions{
		LocalRepo:                  local,
		Into:                       branch,
		IncludeDirty:               true,
		AllowForceIfLastQuarantine: true,
	})
	if err != nil {
		t.Fatalf("PullBundleOn second snapshot replace: %v", err)
	}
	if got := gitc(local, "show", branch+":a.txt"); got != "dirty-v3" {
		t.Fatalf("updated branch a.txt = %q, want dirty-v3", got)
	}
	_ = res2

	// 4. Uncommitted flagged file (.envrc) is refused by P1.10 review!
	_ = os.WriteFile(filepath.Join(remote, ".envrc"), []byte("export EVIL=1\n"), 0o600)
	_, err = PullBundleOn(context.Background(), tr, h, s, PullBundleOptions{
		LocalRepo:                  local,
		Into:                       branch,
		IncludeDirty:               true,
		AllowForceIfLastQuarantine: true,
	})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "pull_flagged" {
		t.Fatalf("flagged uncommitted file err = %#v, want pull_flagged", err)
	}
	_ = os.Remove(filepath.Join(remote, ".envrc"))

	// 5. If user makes their own commit on <brand>/my-app, AllowForceIfLastQuarantine
	// MUST refuse rather than overwriting the user's commit!
	gitc(local, "checkout", "-q", branch)
	_ = os.WriteFile(filepath.Join(local, "user.txt"), []byte("mine\n"), 0o600)
	gitc(local, "add", "user.txt")
	gitc(local, "commit", "-q", "-m", "user commit")
	gitc(local, "checkout", "-q", "main")
	_ = os.WriteFile(filepath.Join(remote, "a.txt"), []byte("dirty-v4\n"), 0o600)
	_, err = PullBundleOn(context.Background(), tr, h, s, PullBundleOptions{
		LocalRepo:                  local,
		Into:                       branch,
		IncludeDirty:               true,
		AllowForceIfLastQuarantine: true,
	})
	if !errors.As(err, &ue) || ue.Code != "branch_diverged" {
		t.Fatalf("diverged user branch err = %#v, want branch_diverged", err)
	}
}
