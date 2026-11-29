package supervisor_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supervisor"
)

func TestSupervisorPullBundleIncludeDirtyAndProbe(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	th := hosttest.New(t)
	h, tr := th.ClientHost("box")

	work := filepath.Join(th.Home, "repo")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	gitMust(t, work, "init", "-q", "-b", "main")
	_ = os.WriteFile(filepath.Join(work, "base.txt"), []byte("base\n"), 0o600)
	_ = os.WriteFile(filepath.Join(work, "drop.txt"), []byte("drop\n"), 0o600)
	gitMust(t, work, "add", ".")
	gitMust(t, work, "commit", "-q", "-m", "base")
	baseSHA := gitMust(t, work, "rev-parse", "HEAD")

	local := t.TempDir()
	gitMust(t, local, "clone", "-q", work, ".")

	// Guest adds 1 commit, modifies a tracked file, deletes a tracked file, and creates an untracked file.
	_ = os.WriteFile(filepath.Join(work, "committed.txt"), []byte("guest-commit\n"), 0o600)
	gitMust(t, work, "add", "committed.txt")
	gitMust(t, work, "commit", "-q", "-m", "guest work")
	commitHead := gitMust(t, work, "rev-parse", "HEAD")

	_ = os.WriteFile(filepath.Join(work, "base.txt"), []byte("dirty-edit\n"), 0o600)
	_ = os.Remove(filepath.Join(work, "drop.txt"))
	_ = os.WriteFile(filepath.Join(work, "untracked.txt"), []byte("fresh-untracked\n"), 0o600)
	statusBefore := gitMust(t, work, "status", "--porcelain")
	refsBefore := gitMust(t, work, "show-ref")

	const id = "wdir2345"
	now := time.Now().UTC()
	m := &host.Manifest{
		Schema:    1,
		ID:        id,
		Name:      "demo",
		CreatedAt: now,
		Agent:     host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh", "-c", "sleep 60"}},
		Cwd:       work,
		Env:       []string{"HOME=" + th.Home, "PATH=" + os.Getenv("PATH"), "TERM=xterm-256color"},
		Term:      host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
		Run:       host.Runtime{Socket: paths.Socket(id), BootID: host.BootID()},
		Status:    host.Status{State: host.StateStarting, Since: now},
		SeedHeads: map[string]string{work: baseSHA},
		Wall: &host.WallRecord{
			Level:          "process",
			Driver:         "plain",
			WorkspaceHost:  work,
			WorkspaceGuest: work,
		},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	sb := &inProcSandbox{runDir: paths.GuestRuntimeDir(id)}
	supDone := make(chan error, 1)
	go func() {
		supDone <- supervisor.RunWith(id, sb, supervisor.Options{
			HeartbeatTimeout: 10 * time.Second,
			TickInterval:     200 * time.Millisecond,
			StopGrace:        time.Second,
		})
	}()
	t.Cleanup(func() {
		_, _ = host.HolderRequest(id, "kill", nil, 3*time.Second)
		select {
		case <-supDone:
		case <-time.After(10 * time.Second):
		}
		_ = os.RemoveAll(paths.SessionDir(id))
	})
	hosttest.WaitFor(t, 10*time.Second, "supervisor running", func() bool {
		lm, err := host.LoadManifest(id)
		return err == nil && lm.Status.State == host.StateWorking
	})

	sess := &client.Session{
		ID:   id,
		Name: "demo",
		Cwd:  work,
		Wall: &api.WallInfo{Level: "process", Driver: "plain"},
	}
	branch := client.DefaultPullBranch(sess.Name, sess.ID)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 1. ProbeOnly returns commit count and dirty count without mutating guest repo.
	probe, err := client.ProbePullBundleOn(ctx, tr, h, sess, client.PullBundleOptions{
		LocalRepo:    local,
		Into:         branch,
		IncludeDirty: true,
	})
	if err != nil {
		t.Fatalf("ProbePullBundleOn: %v", err)
	}
	if probe.NothingNew || probe.Commits != 1 || !probe.HasDirty || probe.Dirty != 3 || probe.CommitHead != commitHead {
		t.Fatalf("probe = %+v, want commits=1 hasDirty=true dirty=3 commitHead=%s", probe, commitHead)
	}

	// 2. Full reviewed PullBundleOn with IncludeDirty brings commit + uncommitted snapshot into <brand>/demo.
	res, err := client.PullBundleOn(ctx, tr, h, sess, client.PullBundleOptions{
		LocalRepo:                  local,
		Into:                       branch,
		IncludeDirty:               true,
		AllowForceIfLastQuarantine: true,
	})
	if err != nil {
		t.Fatalf("PullBundleOn IncludeDirty: %v", err)
	}
	if !res.HasDirty || res.CommitHead != commitHead || res.Head == commitHead || res.Into != branch {
		t.Fatalf("res = %+v", res)
	}
	if got := gitMust(t, local, "show", branch+":committed.txt"); got != "guest-commit" {
		t.Fatalf("committed.txt = %q", got)
	}
	if got := gitMust(t, local, "show", branch+":base.txt"); got != "dirty-edit" {
		t.Fatalf("base.txt = %q", got)
	}
	if got := gitMust(t, local, "show", branch+":untracked.txt"); got != "fresh-untracked" {
		t.Fatalf("untracked.txt = %q", got)
	}
	if cmd := exec.CommandContext(ctx, "git", "-C", local, "cat-file", "-e", branch+":drop.txt"); cmd.Run() == nil {
		t.Fatal("deleted drop.txt still present in snapshot commit")
	}
	// Parent of snapshot commit is the real guest commitHead.
	if parent := gitMust(t, local, "rev-parse", branch+"^"); parent != commitHead {
		t.Fatalf("snapshot parent = %s, want %s", parent, commitHead)
	}
	// Laptop working tree is completely untouched.
	if b, _ := os.ReadFile(filepath.Join(local, "base.txt")); string(b) != "base\n" {
		t.Fatalf("laptop base.txt modified: %q", b)
	}
	// Guest working tree, index, HEAD and refs are completely untouched!
	if got := gitMust(t, work, "status", "--porcelain"); got != statusBefore {
		t.Fatalf("guest status changed:\ngot:\n%s\nwant:\n%s", got, statusBefore)
	}
	if got := gitMust(t, work, "show-ref"); got != refsBefore {
		t.Fatalf("guest refs leaked temp snapshot ref:\ngot:\n%s\nwant:\n%s", got, refsBefore)
	}

	// 3. Detached HEAD + dirty edit works cleanly with IncludeDirty.
	gitMust(t, work, "checkout", "-q", "--detach", "HEAD")
	_ = os.WriteFile(filepath.Join(work, "detached.txt"), []byte("detached-ok\n"), 0o600)
	resDet, err := client.PullBundleOn(ctx, tr, h, sess, client.PullBundleOptions{
		LocalRepo:                  local,
		Into:                       branch,
		IncludeDirty:               true,
		AllowForceIfLastQuarantine: true,
	})
	if err != nil {
		t.Fatalf("PullBundleOn detached IncludeDirty: %v", err)
	}
	if !resDet.HasDirty {
		t.Fatalf("expected HasDirty on detached HEAD pull: %+v", resDet)
	}
	if got := gitMust(t, local, "show", branch+":detached.txt"); got != "detached-ok" {
		t.Fatalf("detached.txt = %q", got)
	}

	// 4. Flagged uncommitted file inside sandbox is refused by review scanner.
	_ = os.WriteFile(filepath.Join(work, ".envrc"), []byte("export PWN=1\n"), 0o600)
	_, err = client.PullBundleOn(ctx, tr, h, sess, client.PullBundleOptions{
		LocalRepo:                  local,
		Into:                       branch,
		IncludeDirty:               true,
		AllowForceIfLastQuarantine: true,
	})
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "pull_flagged" {
		t.Fatalf("flagged dirty file inside sandbox err = %#v, want pull_flagged", err)
	}
	if strings.Contains(gitMust(t, work, "show-ref"), "pull-snap") {
		t.Fatal("temporary pull-snap ref leaked in guest repo")
	}
}
