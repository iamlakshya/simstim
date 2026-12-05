package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestG10SessionAndDebugCommandsJSON(t *testing.T) {
	newTestHost(t)
	id := newSession(t, "dbg", "/bin/sh", "-c", "exec sleep 60")

	// config path --json
	out, errOut, err := runApart(t, "config", "path", "--json")
	if err != nil || errOut != "" {
		t.Fatalf("config path --json: err=%v stderr=%q", err, errOut)
	}
	checkJSON(t, "config path --json", out, false)
	if err := schema.ValidateCLIOutput("config_path", []byte(out)); err != nil {
		t.Fatalf("config path --json schema: %v\n%s", err, out)
	}
	var cfgPath schema.ConfigPathResult
	if err := json.Unmarshal([]byte(out), &cfgPath); err != nil || !strings.HasSuffix(cfgPath.Config, "config.toml") || !strings.HasSuffix(cfgPath.Hosts, "hosts.toml") {
		t.Fatalf("config path --json decoded=%+v err=%v", cfgPath, err)
	}

	// rename --json
	out, errOut, err = runApart(t, "rename", "box/dbg", "renamed", "--json")
	if err != nil || errOut != "" {
		t.Fatalf("rename --json: err=%v stderr=%q", err, errOut)
	}
	checkJSON(t, "rename --json", out, false)
	if err := schema.ValidateCLIOutput("rename", []byte(out)); err != nil {
		t.Fatalf("rename --json schema: %v\n%s", err, out)
	}
	var ren schema.RenameResult
	if err := json.Unmarshal([]byte(out), &ren); err != nil || ren.OldName != "dbg" || ren.Name != "renamed" || ren.Address != "box/"+id {
		t.Fatalf("rename --json decoded=%+v err=%v", ren, err)
	}

	// send --json (uses the session schema consistently with send --wait --json)
	out, errOut, err = runApart(t, "send", "box/renamed", "hello", "--no-enter", "--json")
	if err != nil || errOut != "" {
		t.Fatalf("send --no-enter --json: err=%v stderr=%q", err, errOut)
	}
	checkJSON(t, "send --no-enter --json", out, false)
	if err := schema.ValidateCLIOutput("session", []byte(out)); err != nil {
		t.Fatalf("send --json schema: %v\n%s", err, out)
	}
	var sent schema.Session
	if err := json.Unmarshal([]byte(out), &sent); err != nil || sent.ID != id || sent.Address != "box/"+id {
		t.Fatalf("send --no-enter --json decoded=%+v err=%v", sent, err)
	}

	// debug start --json
	out, errOut, err = runApart(t, "debug", "start", "box/renamed", "--for", "10m", "--only", "memory,runtime", "--json")
	if err != nil || errOut != "" {
		t.Fatalf("debug start --json: err=%v stderr=%q", err, errOut)
	}
	checkJSON(t, "debug start --json", out, false)
	if err := schema.ValidateCLIOutput("debug_start", []byte(out)); err != nil {
		t.Fatalf("debug start --json schema: %v\n%s", err, out)
	}
	var dStart schema.DebugStartResult
	if err := json.Unmarshal([]byte(out), &dStart); err != nil || dStart.Address != "box/"+id || dStart.UntilAt == nil || len(dStart.Categories) != 2 {
		t.Fatalf("debug start --json decoded=%+v err=%v", dStart, err)
	}

	// debug save --json
	out, errOut, err = runApart(t, "debug", "save", "box/renamed", "--json")
	if err != nil || errOut != "" {
		t.Fatalf("debug save --json: err=%v stderr=%q", err, errOut)
	}
	checkJSON(t, "debug save --json", out, false)
	if err := schema.ValidateCLIOutput("debug_save", []byte(out)); err != nil {
		t.Fatalf("debug save --json schema: %v\n%s", err, out)
	}
	var dSave schema.DebugSaveResult
	if err := json.Unmarshal([]byte(out), &dSave); err != nil || dSave.Path == "" || dSave.SizeBytes <= 0 {
		t.Fatalf("debug save --json decoded=%+v err=%v", dSave, err)
	}

	// debug profile --json (heap and cpu, confirming countDown writes nothing to stderr)
	out, errOut, err = runApart(t, "debug", "profile", "box/renamed", "cpu", "--for", "1s", "--json")
	if err != nil || errOut != "" {
		t.Fatalf("debug profile cpu --json: err=%v stderr=%q", err, errOut)
	}
	checkJSON(t, "debug profile cpu --json", out, false)
	if err := schema.ValidateCLIOutput("debug_profile", []byte(out)); err != nil {
		t.Fatalf("debug profile cpu --json schema: %v\n%s", err, out)
	}
	var dProf schema.DebugProfileResult
	if err := json.Unmarshal([]byte(out), &dProf); err != nil || dProf.Kind != "cpu" || dProf.DurationS != 1 || dProf.SizeBytes <= 0 {
		t.Fatalf("debug profile cpu --json decoded=%+v err=%v", dProf, err)
	}

	// debug bundle --json (stderr must remain empty: no "Collecting..." line)
	t.Chdir(t.TempDir())
	out, errOut, err = runApart(t, "debug", "bundle", "box/renamed", "--json")
	if err != nil || errOut != "" {
		t.Fatalf("debug bundle --json: err=%v stderr=%q", err, errOut)
	}
	checkJSON(t, "debug bundle --json", out, false)
	if err := schema.ValidateCLIOutput("debug_bundle", []byte(out)); err != nil {
		t.Fatalf("debug bundle --json schema: %v\n%s", err, out)
	}
	var dBundle schema.DebugBundleResult
	if err := json.Unmarshal([]byte(out), &dBundle); err != nil || dBundle.Path == "" || dBundle.SizeBytes <= 0 || len(dBundle.Files) == 0 {
		t.Fatalf("debug bundle --json decoded=%+v err=%v", dBundle, err)
	}

	// debug stop --json (first active, then already off)
	out, errOut, err = runApart(t, "debug", "stop", "box/renamed", "--json")
	if err != nil || errOut != "" {
		t.Fatalf("debug stop --json: err=%v stderr=%q", err, errOut)
	}
	checkJSON(t, "debug stop --json", out, false)
	if err := schema.ValidateCLIOutput("debug_stop", []byte(out)); err != nil {
		t.Fatalf("debug stop --json schema: %v\n%s", err, out)
	}
	var dStop schema.DebugStopResult
	if err := json.Unmarshal([]byte(out), &dStop); err != nil || !dStop.Stopped || dStop.File == "" {
		t.Fatalf("debug stop --json decoded=%+v err=%v", dStop, err)
	}
	out, errOut, err = runApart(t, "debug", "stop", "box/renamed", "--json")
	if err != nil || errOut != "" {
		t.Fatalf("second debug stop --json: err=%v stderr=%q", err, errOut)
	}
	var dStop2 schema.DebugStopResult
	if err := json.Unmarshal([]byte(out), &dStop2); err != nil || dStop2.Stopped {
		t.Fatalf("second debug stop --json decoded=%+v err=%v", dStop2, err)
	}

	// rm --json without -y fails with exit 4 (needs_answer) and keeps the session.
	out, errOut, code := mainRun(t, "rm", "box/renamed", "--json")
	if code != 4 || out != "" {
		t.Fatalf("rm --json without -y: exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if err := schema.Validate("error", []byte(errOut)); err != nil {
		t.Fatalf("rm --json error schema: %v\n%s", err, errOut)
	}
	var errLine schema.ErrorLine
	if err := json.Unmarshal([]byte(errOut), &errLine); err != nil || errLine.Error.Kind != "needs_answer" || !strings.Contains(errLine.Error.Try, brand.Name+" rm ") || !strings.Contains(errLine.Error.Try, "-y") {
		t.Fatalf("rm --json without -y error=%+v err=%v", errLine, err)
	}

	// rm -y --json deletes the session and prints schema.RemoveResult.
	out, errOut, err = runApart(t, "rm", "box/renamed", "-y", "--json")
	if err != nil || errOut != "" {
		t.Fatalf("rm -y --json: err=%v stderr=%q", err, errOut)
	}
	checkJSON(t, "rm -y --json", out, false)
	if err := schema.ValidateCLIOutput("rm", []byte(out)); err != nil {
		t.Fatalf("rm -y --json schema: %v\n%s", err, out)
	}
	var rmRes schema.RemoveResult
	if err := json.Unmarshal([]byte(out), &rmRes); err != nil || !rmRes.Deleted || rmRes.ID != id || rmRes.Address != "box/"+id {
		t.Fatalf("rm -y --json decoded=%+v err=%v", rmRes, err)
	}
}

func TestG10PullAndCPJSON(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	hosttest.SkipOnGit254(t)
	th := newTestHost(t)
	th.h.Install(client.HelperVersion(), "")

	gitc := func(dir string, args ...string) {
		t.Helper()
		out, err := runGit(dir, args...)
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}

	remote := filepath.Join(th.h.Home, "src", "json-pull")
	if err := os.MkdirAll(remote, 0o755); err != nil {
		t.Fatal(err)
	}
	baseShared := "line 1\nline 2\nline 3\nline 4\nline 5\nline 6\nline 7\nline 8\n"
	gitc(remote, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(remote, "shared.txt"), []byte(baseShared), 0o644); err != nil {
		t.Fatal(err)
	}
	gitc(remote, "add", "shared.txt")
	gitc(remote, "commit", "-q", "-m", "base")

	local := filepath.Join(th.h.Root, "json-clone")
	gitc(th.h.Root, "clone", "-q", remote, local)

	remoteShared := strings.Replace(baseShared, "line 8\n", "remote line 8\n", 1)
	if err := os.WriteFile(filepath.Join(remote, "shared.txt"), []byte(remoteShared), 0o644); err != nil {
		t.Fatal(err)
	}
	gitc(remote, "add", "shared.txt")
	gitc(remote, "commit", "-q", "-m", "remote edit")
	if err := os.WriteFile(filepath.Join(remote, "dirty.txt"), []byte("uncommitted\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	okSaid(t, "new", "box", "--detach", "--wall", "none", "--downgrade", "--name", "app", "--dir", remote, "--", "sleep", "60")
	t.Chdir(local)

	// 1. pull --into --json (branch mode)
	out, errOut, err := runApart(t, "pull", "box/app", "--into", "review/app", "--json")
	if err != nil || errOut != "" {
		t.Fatalf("pull --into --json: err=%v stderr=%q", err, errOut)
	}
	checkJSON(t, "pull --into --json", out, false)
	if err := schema.ValidateCLIOutput("pull", []byte(out)); err != nil {
		t.Fatalf("pull --into --json schema: %v\n%s", err, out)
	}
	var pr schema.PullResult
	if err := json.Unmarshal([]byte(out), &pr); err != nil || pr.Mode != "branch" || pr.Into != "review/app" || pr.Stat == nil || pr.Stat.Files != 1 {
		t.Fatalf("pull --into --json decoded=%+v err=%v", pr, err)
	}

	// 2. pull --include-dirty --apply --json (apply mode)
	out, errOut, err = runApart(t, "pull", "box/app", "--include-dirty", "--apply", "--json")
	if err != nil || errOut != "" {
		t.Fatalf("pull --apply --json: err=%v stderr=%q", err, errOut)
	}
	checkJSON(t, "pull --apply --json", out, false)
	if err := schema.ValidateCLIOutput("pull", []byte(out)); err != nil {
		t.Fatalf("pull --apply --json schema: %v\n%s", err, out)
	}
	var ap schema.PullResult
	if err := json.Unmarshal([]byte(out), &ap); err != nil || ap.Mode != "apply" || !ap.Applied || !ap.HasDirty || ap.Stat == nil || ap.Stat.Files != 2 {
		t.Fatalf("pull --apply --json decoded=%+v err=%v", ap, err)
	}

	// 3. Conflicting pull --apply --json emits 7.4 error JSON with data.conflicts.
	gitc(local, "reset", "--hard", "-q", "HEAD")
	_ = os.Remove(filepath.Join(local, "dirty.txt"))
	conflictShared := strings.Replace(baseShared, "line 8\n", "CONFLICT local line 8\n", 1)
	if err := os.WriteFile(filepath.Join(local, "shared.txt"), []byte(conflictShared), 0o644); err != nil {
		t.Fatal(err)
	}
	gitc(local, "add", "shared.txt")
	gitc(local, "commit", "-q", "-m", "conflict")

	out, errOut, code := mainRun(t, "pull", "box/app", "--apply", "--json")
	if code != 1 || out != "" {
		t.Fatalf("conflict pull --apply --json: exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if err := schema.Validate("error", []byte(errOut)); err != nil {
		t.Fatalf("conflict error schema: %v\n%s", err, errOut)
	}
	var conflictErr schema.ErrorLine
	if err := json.Unmarshal([]byte(errOut), &conflictErr); err != nil || conflictErr.Error.Code != "apply_conflict" || !strings.Contains(string(conflictErr.Error.Data), "shared.txt") {
		t.Fatalf("conflict error=%+v data=%s err=%v", conflictErr, string(conflictErr.Error.Data), err)
	}

	// 4. Unstaged touched file emits 7.4 error JSON with code apply_dirty and data.files.
	gitc(local, "reset", "--hard", "-q", "HEAD~1")
	unstaged := strings.Replace(baseShared, "line 2\n", "unstaged line 2\n", 1)
	if err := os.WriteFile(filepath.Join(local, "shared.txt"), []byte(unstaged), 0o644); err != nil {
		t.Fatal(err)
	}
	out, errOut, code = mainRun(t, "pull", "box/app", "--include-dirty", "--apply", "--json")
	if code != 1 || out != "" {
		t.Fatalf("apply_dirty pull --json: exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if err := schema.Validate("error", []byte(errOut)); err != nil {
		t.Fatalf("apply_dirty error schema: %v\n%s", err, errOut)
	}
	var dirtyErr schema.ErrorLine
	if err := json.Unmarshal([]byte(errOut), &dirtyErr); err != nil || dirtyErr.Error.Code != "apply_dirty" || !strings.Contains(string(dirtyErr.Error.Data), "shared.txt") {
		t.Fatalf("apply_dirty error=%+v data=%s err=%v", dirtyErr, string(dirtyErr.Error.Data), err)
	}

	// 5. cp --json (from_session, to_session, and flagged error)
	localDir := filepath.Join(th.h.Root, "cp-json-local")
	if err := os.MkdirAll(localDir, 0o755); err != nil {
		t.Fatal(err)
	}
	out, errOut, err = runApart(t, "cp", "box/app:shared.txt", localDir, "--json")
	if err != nil || errOut != "" {
		t.Fatalf("cp from_session --json: err=%v stderr=%q", err, errOut)
	}
	checkJSON(t, "cp from_session --json", out, false)
	if err := schema.ValidateCLIOutput("cp", []byte(out)); err != nil {
		t.Fatalf("cp from_session --json schema: %v\n%s", err, out)
	}
	var cpFrom schema.CopyResult
	if err := json.Unmarshal([]byte(out), &cpFrom); err != nil || cpFrom.Direction != "from_session" || cpFrom.Files != 1 || cpFrom.SizeBytes <= 0 {
		t.Fatalf("cp from_session --json decoded=%+v err=%v", cpFrom, err)
	}

	uploadPath := filepath.Join(localDir, "upload.txt")
	if err := os.WriteFile(uploadPath, []byte("from-laptop\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, errOut, err = runApart(t, "cp", uploadPath, "box/app:upload.txt", "--json")
	if err != nil || errOut != "" {
		t.Fatalf("cp to_session --json: err=%v stderr=%q", err, errOut)
	}
	checkJSON(t, "cp to_session --json", out, false)
	if err := schema.ValidateCLIOutput("cp", []byte(out)); err != nil {
		t.Fatalf("cp to_session --json schema: %v\n%s", err, out)
	}
	var cpTo schema.CopyResult
	if err := json.Unmarshal([]byte(out), &cpTo); err != nil || cpTo.Direction != "to_session" || cpTo.Files != 1 || cpTo.SizeBytes != 12 {
		t.Fatalf("cp to_session --json decoded=%+v err=%v", cpTo, err)
	}

	if err := os.WriteFile(filepath.Join(remote, ".envrc"), []byte("export BAD=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, errOut, code = mainRun(t, "cp", "box/app:.envrc", localDir, "--json")
	if code != 5 || out != "" {
		t.Fatalf("cp flagged --json: exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if err := schema.Validate("error", []byte(errOut)); err != nil {
		t.Fatalf("cp flagged error schema: %v\n%s", err, errOut)
	}

	// 6. pull --json refuses flagged files with exit 5 unless --allow-flagged is set.
	gitc(remote, "add", ".envrc")
	gitc(remote, "commit", "-q", "-m", "add flagged envrc")
	gitc(local, "reset", "--hard", "-q", "HEAD")
	out, errOut, code = mainRun(t, "pull", "box/app", "--into", "review/flagged", "--json")
	if code != 5 || out != "" {
		t.Fatalf("pull flagged --json: exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if err := schema.Validate("error", []byte(errOut)); err != nil {
		t.Fatalf("pull flagged error schema: %v\n%s", err, errOut)
	}
	var pullFlaggedErr schema.ErrorLine
	if err := json.Unmarshal([]byte(errOut), &pullFlaggedErr); err != nil || pullFlaggedErr.Error.Code != "pull_flagged" {
		t.Fatalf("pull flagged error=%+v err=%v", pullFlaggedErr, err)
	}
	out, errOut, err = runApart(t, "pull", "box/app", "--into", "review/flagged", "--allow-flagged", "--json")
	if err != nil || errOut != "" {
		t.Fatalf("pull --allow-flagged --json: err=%v stderr=%q", err, errOut)
	}
	checkJSON(t, "pull --allow-flagged --json", out, false)
	if err := schema.ValidateCLIOutput("pull", []byte(out)); err != nil {
		t.Fatalf("pull --allow-flagged --json schema: %v\n%s", err, out)
	}
}

func TestG10PullConversationJSON(t *testing.T) {
	_, tr := fakeBox(t, []client.Session{{
		ID: "abcd2345", Name: "conv", Agent: "claude", Alive: true,
		Wall: &api.WallInfo{Level: api.LevelProcess, Driver: "bwrap"},
	}})
	tr.Features = []string{api.FeatureSFTP}
	oldProbe, oldPull := probeSessionConversation, pullSessionConversation
	t.Cleanup(func() { probeSessionConversation, pullSessionConversation = oldProbe, oldPull })

	t.Run("pulled files", func(t *testing.T) {
		probeSessionConversation = func(context.Context, client.Host, *client.Session, string, string) (client.ConversationProbe, error) {
			return client.ConversationProbe{AgentKind: "claude", LocalTarget: "~/.claude/projects/demo", TotalFiles: 1, NewFiles: 1, NewBytes: 42}, nil
		}
		pullSessionConversation = func(context.Context, client.Host, *client.Session, string, client.PullConversationOptions) (client.PullConversationResult, error) {
			return client.PullConversationResult{AgentKind: "claude", LocalTarget: "~/.claude/projects/demo", Files: 1, Bytes: 42}, nil
		}

		out, errOut, err := runApart(t, "pull", "box/conv", "--conversation", "--json")
		if err != nil || errOut != "" {
			t.Fatalf("pull --conversation --json: err=%v stderr=%q", err, errOut)
		}
		checkJSON(t, "pull --conversation --json", out, false)
		if err := schema.ValidateCLIOutput("pull", []byte(out)); err != nil {
			t.Fatalf("pull --conversation --json schema: %v\n%s", err, out)
		}
		var pr schema.PullResult
		if err := json.Unmarshal([]byte(out), &pr); err != nil || pr.Mode != "conversation" || pr.Conversation == nil || !pr.Conversation.Found || pr.Conversation.Files != 1 || pr.Conversation.SizeBytes != 42 {
			t.Fatalf("pull --conversation --json decoded=%+v err=%v", pr, err)
		}
	})

	t.Run("not found", func(t *testing.T) {
		probeSessionConversation = func(context.Context, client.Host, *client.Session, string, string) (client.ConversationProbe, error) {
			return client.ConversationProbe{AgentKind: "claude", LocalTarget: "~/.claude/projects/demo", TotalFiles: 0}, nil
		}
		out, errOut, err := runApart(t, "pull", "box/conv", "--conversation", "--json")
		if err != nil || errOut != "" {
			t.Fatalf("pull --conversation (not found) --json: err=%v stderr=%q", err, errOut)
		}
		if err := schema.ValidateCLIOutput("pull", []byte(out)); err != nil {
			t.Fatalf("pull --conversation (not found) schema: %v\n%s", err, out)
		}
		var pr schema.PullResult
		if err := json.Unmarshal([]byte(out), &pr); err != nil || pr.Conversation == nil || pr.Conversation.Found || pr.Conversation.UpToDate {
			t.Fatalf("pull --conversation (not found) decoded=%+v err=%v", pr, err)
		}
	})

	t.Run("up to date", func(t *testing.T) {
		probeSessionConversation = func(context.Context, client.Host, *client.Session, string, string) (client.ConversationProbe, error) {
			return client.ConversationProbe{AgentKind: "claude", LocalTarget: "~/.claude/projects/demo", TotalFiles: 2, NewFiles: 0}, nil
		}
		out, errOut, err := runApart(t, "pull", "box/conv", "--conversation", "--json")
		if err != nil || errOut != "" {
			t.Fatalf("pull --conversation (up_to_date) --json: err=%v stderr=%q", err, errOut)
		}
		if err := schema.ValidateCLIOutput("pull", []byte(out)); err != nil {
			t.Fatalf("pull --conversation (up_to_date) schema: %v\n%s", err, out)
		}
		var pr schema.PullResult
		if err := json.Unmarshal([]byte(out), &pr); err != nil || pr.Conversation == nil || !pr.Conversation.Found || !pr.Conversation.UpToDate {
			t.Fatalf("pull --conversation (up_to_date) decoded=%+v err=%v", pr, err)
		}
	})

	t.Run("skipped files are not reported up to date", func(t *testing.T) {
		probeSessionConversation = func(context.Context, client.Host, *client.Session, string, string) (client.ConversationProbe, error) {
			return client.ConversationProbe{AgentKind: "claude", LocalTarget: "~/.claude/projects/demo", TotalFiles: 1, NewFiles: 1}, nil
		}
		pullSessionConversation = func(context.Context, client.Host, *client.Session, string, client.PullConversationOptions) (client.PullConversationResult, error) {
			return client.PullConversationResult{AgentKind: "claude", LocalTarget: "~/.claude/projects/demo", Skipped: []string{"symlink.jsonl"}}, nil
		}
		out, errOut, err := runApart(t, "pull", "box/conv", "--conversation", "--json")
		if err != nil || errOut != "" {
			t.Fatalf("pull --conversation (skipped) --json: err=%v stderr=%q", err, errOut)
		}
		var pr schema.PullResult
		if err := json.Unmarshal([]byte(out), &pr); err != nil || pr.Conversation == nil || pr.Conversation.UpToDate || len(pr.Conversation.Skipped) != 1 {
			t.Fatalf("pull --conversation (skipped) decoded=%+v err=%v", pr, err)
		}
	})
}

func TestG10SSHConfigAndAgentsInstallJSON(t *testing.T) {
	t.Run("ssh-config", func(t *testing.T) {
		h := hosttest.New(t)
		h.Script("ssh", "#!/bin/sh\nfor a in \"$@\"; do case \"$a\" in *'$'*) exit 255 ;; esac; done\nexit 0\n")
		t.Setenv("PATH", filepath.Join(h.Root, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))

		// Without --yes: writes managed files, leaves ~/.ssh/config unchanged, emits JSON warning on stderr.
		out, errOut, err := runApart(t, "ssh-config", "--json")
		if err != nil {
			t.Fatalf("ssh-config --json: %v\n%s", err, errOut)
		}
		checkJSON(t, "ssh-config --json", out, false)
		if err := schema.ValidateCLIOutput("ssh_config", []byte(out)); err != nil {
			t.Fatalf("ssh-config --json schema: %v\n%s", err, out)
		}
		if err := schema.Validate("warning", []byte(strings.TrimSpace(errOut))); err != nil {
			t.Fatalf("ssh-config --json warning schema: %v\n%s", err, errOut)
		}
		var res schema.SSHConfigResult
		if err := json.Unmarshal([]byte(out), &res); err != nil || res.Action != "written" || res.IncludeAdded || res.IncludePresent {
			t.Fatalf("ssh-config --json decoded=%+v err=%v", res, err)
		}

		// With --yes: adds Include line cleanly with empty stderr.
		out, errOut, err = runApart(t, "ssh-config", "--yes", "--json")
		if err != nil || errOut != "" {
			t.Fatalf("ssh-config --yes --json: err=%v stderr=%q", err, errOut)
		}
		checkJSON(t, "ssh-config --yes --json", out, false)
		if err := schema.ValidateCLIOutput("ssh_config", []byte(out)); err != nil {
			t.Fatalf("ssh-config --yes --json schema: %v\n%s", err, out)
		}
		var resYes schema.SSHConfigResult
		if err := json.Unmarshal([]byte(out), &resYes); err != nil || !resYes.IncludeAdded || !resYes.IncludePresent {
			t.Fatalf("ssh-config --yes --json decoded=%+v err=%v", resYes, err)
		}

		// --remove --json
		out, errOut, err = runApart(t, "ssh-config", "--remove", "--json")
		if err != nil || errOut != "" {
			t.Fatalf("ssh-config --remove --json: err=%v stderr=%q", err, errOut)
		}
		checkJSON(t, "ssh-config --remove --json", out, false)
		if err := schema.ValidateCLIOutput("ssh_config", []byte(out)); err != nil {
			t.Fatalf("ssh-config --remove --json schema: %v\n%s", err, out)
		}
		var resRem schema.SSHConfigResult
		if err := json.Unmarshal([]byte(out), &resRem); err != nil || resRem.Action != "removed" || !resRem.RemovedInclude || !resRem.RemovedDir {
			t.Fatalf("ssh-config --remove --json decoded=%+v err=%v", resRem, err)
		}
	})

	t.Run("agents install", func(t *testing.T) {
		_, tr := fakeBox(t, nil)
		tr.SetAgents([]api.AgentCheck{claudeCheck(api.LoginYes, "")})

		// Already installed without --reinstall: reports check, starts nothing.
		out, errOut, err := runApart(t, "agents", "install", "claude", "box", "--json")
		if err != nil || errOut != "" {
			t.Fatalf("agents install --json (installed): err=%v stderr=%q", err, errOut)
		}
		checkJSON(t, "agents install --json (installed)", out, false)
		if err := schema.ValidateCLIOutput("agent_install", []byte(out)); err != nil {
			t.Fatalf("agents install --json schema: %v\n%s", err, out)
		}
		var inst schema.AgentInstallResult
		if err := json.Unmarshal([]byte(out), &inst); err != nil || !inst.Installed || inst.Started || inst.Check == nil || starts(tr) != 0 {
			t.Fatalf("agents install (installed) decoded=%+v starts=%d err=%v", inst, starts(tr), err)
		}

		// With --reinstall: starts installer session detached and reports session.
		out, errOut, err = runApart(t, "agents", "install", "claude", "box", "--reinstall", "--json")
		if err != nil || errOut != "" {
			t.Fatalf("agents install --reinstall --json: err=%v stderr=%q", err, errOut)
		}
		checkJSON(t, "agents install --reinstall --json", out, false)
		if err := schema.ValidateCLIOutput("agent_install", []byte(out)); err != nil {
			t.Fatalf("agents install --reinstall --json schema: %v\n%s", err, out)
		}
		var reinst schema.AgentInstallResult
		if err := json.Unmarshal([]byte(out), &reinst); err != nil || reinst.Installed || !reinst.Started || !reinst.Reinstall || reinst.Session == nil || !strings.HasPrefix(reinst.Session.Address, "box/") || starts(tr) != 1 {
			t.Fatalf("agents install --reinstall decoded=%+v starts=%d err=%v", reinst, starts(tr), err)
		}
	})
}

func TestG10DoctorTerminalAndKeysJSON(t *testing.T) {
	t.Run("no terminal returns exit 2 JSON error", func(t *testing.T) {
		newTestHost(t)
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		defer w.Close()
		oldIn := os.Stdin
		os.Stdin = r
		defer func() { os.Stdin = oldIn }()

		for _, sub := range []string{"terminal", "keys"} {
			out, errOut, code := mainRun(t, "doctor", sub, "--json")
			if code != 2 || out != "" {
				t.Fatalf("doctor %s --json without tty: exit=%d stdout=%q stderr=%q", sub, code, out, errOut)
			}
			if err := schema.Validate("error", []byte(errOut)); err != nil {
				t.Fatalf("doctor %s --json error schema: %v\n%s", sub, err, errOut)
			}
			if !strings.Contains(errOut, `"code":"no_terminal"`) {
				t.Errorf("doctor %s --json error = %s, want no_terminal", sub, errOut)
			}
		}
	})

	t.Run("doctor terminal --json keeps stdout pure JSON when piped", func(t *testing.T) {
		newTestHost(t)
		t.Setenv("COLORTERM", "truecolor")
		t.Setenv("TERM", "xterm-256color")
		term := hosttest.NewTerminal(t, 90, 30)
		outR, outW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		errR, errW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		oldIn, oldOut, oldErr := os.Stdin, os.Stdout, os.Stderr
		os.Stdin, os.Stdout, os.Stderr = term.TTY, outW, errW
		root := Root()
		args := []string{"doctor", "terminal", "--json"}
		root.SetArgs(args)
		done, stop := runInBackground(root, args)
		t.Cleanup(func() {
			stop()
			os.Stdin, os.Stdout, os.Stderr = oldIn, oldOut, oldErr
			_ = outR.Close()
			_ = outW.Close()
			_ = errR.Close()
			_ = errW.Close()
		})

		term.WaitFor("\x1b[c")
		term.Type("\x1bP>|TestTerm 1.2\x1b\\\x1b[?1u\x1b[?2026;2$y\x1b[?2027;4$y\x1b[?2031;0$y\x1b[?2004;1$y\x1b]11;rgb:1e1e/1e1e/2e2e\x1b\\\x1b[?62;22c")
		if err := wait(t, done); err != nil {
			t.Fatal(err)
		}
		_ = outW.Close()
		_ = errW.Close()
		stdoutBytes, _ := io.ReadAll(outR)
		stderrBytes, _ := io.ReadAll(errR)
		if len(stderrBytes) != 0 {
			t.Errorf("doctor terminal --json stderr = %q, want empty", stderrBytes)
		}
		out := string(stdoutBytes)
		if strings.ContainsRune(out, 0x1b) {
			t.Fatalf("doctor terminal --json leaked escape bytes into stdout: %q", out)
		}
		checkJSON(t, "doctor terminal --json", out, false)
		if err := schema.ValidateCLIOutput("doctor_terminal", stdoutBytes); err != nil {
			t.Fatalf("doctor terminal --json schema: %v\n%s", err, out)
		}
		var rep schema.DoctorTerminalResult
		if err := json.Unmarshal(stdoutBytes, &rep); err != nil || rep.Terminal != "TestTerm 1.2" || !rep.XTVersion || rep.Background != "rgb:1e1e/1e1e/2e2e" || len(rep.Capabilities) == 0 {
			t.Fatalf("doctor terminal --json decoded=%+v err=%v", rep, err)
		}
	})

	t.Run("doctor keys --json streams NDJSON on stdout without escapes", func(t *testing.T) {
		newTestHost(t)
		term := hosttest.NewTerminal(t, 90, 30)
		outR, outW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		errR, errW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		oldIn, oldOut, oldErr := os.Stdin, os.Stdout, os.Stderr
		os.Stdin, os.Stdout, os.Stderr = term.TTY, outW, errW
		root := Root()
		args := []string{"doctor", "keys", "--json"}
		root.SetArgs(args)
		done, stop := runInBackground(root, args)
		cmdDone := make(chan error, 1)
		go func() {
			err := <-done
			_ = outW.Close()
			cmdDone <- err
		}()
		t.Cleanup(func() {
			stop()
			os.Stdin, os.Stdout, os.Stderr = oldIn, oldOut, oldErr
			_ = outR.Close()
			_ = outW.Close()
			_ = errR.Close()
			_ = errW.Close()
		})

		term.WaitFor("\x1b[>31u\x1b[?2004h")
		sc := bufio.NewScanner(outR)
		inputs := []struct {
			raw  string
			kind string
		}{
			{"a", "key"},
			{"\x1c", "detach"},
			{"\x1b[200~hi\x1b[201~", "paste"},
			{"q", "key"},
			{"q", "key"},
		}
		var lines []string
		for i, in := range inputs {
			term.Type(in.raw)
			if !sc.Scan() {
				t.Fatalf("line %d (%s): scanner ended early: %v", i, in.kind, sc.Err())
			}
			line := sc.Text()
			if strings.ContainsRune(line, 0x1b) {
				t.Fatalf("doctor keys --json line %d leaked escape bytes: %q", i, line)
			}
			if err := schema.Validate("doctor_key", []byte(line)); err != nil {
				t.Fatalf("line %d schema: %v\n%s", i, err, line)
			}
			var ev schema.DoctorKeyEvent
			if err := json.Unmarshal([]byte(line), &ev); err != nil || ev.V != 1 || ev.Kind != in.kind {
				t.Fatalf("line %d decoded=%+v want kind=%q err=%v", i, ev, in.kind, err)
			}
			lines = append(lines, line)
		}
		if err := wait(t, cmdDone); err != nil {
			t.Fatal(err)
		}
		term.WaitFor("\x1b[<u\x1b[?2004l")
		_ = errW.Close()
		if sc.Scan() {
			t.Errorf("unexpected extra NDJSON line after quit: %q", sc.Text())
		}
		stderrBytes, _ := io.ReadAll(errR)
		if len(stderrBytes) != 0 {
			t.Errorf("doctor keys --json stderr = %q, want empty", stderrBytes)
		}
		if len(lines) != len(inputs) {
			t.Fatalf("doctor keys --json lines = %d, want %d", len(lines), len(inputs))
		}
	})
}
