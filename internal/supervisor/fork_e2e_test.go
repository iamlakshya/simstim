package supervisor_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/supervisor"
	"github.com/iamlakshya/simstim/internal/version"
)

func TestSupervisorForkFreezesShellWriterInOwnProcessGroup(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("freezing a process tree needs Linux cgroups")
	}
	h := hosttest.New(t)
	home := h.Home
	helperExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	parentID := "frza2345"
	childID := "frz23456"
	workDir := paths.WorkDir(parentID)
	if err := paths.EnsurePrivateDir(workDir); err != nil {
		t.Fatal(err)
	}
	writerLog := filepath.Join(workDir, "writer.log")

	now := time.Now().UTC()
	m := &host.Manifest{
		Schema: 1, ID: parentID, Name: "freeze-parent", CreatedAt: now, HostVersion: version.Version,
		Agent:  host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh", "-c", "exec sleep 60"}},
		Cwd:    workDir,
		Env:    []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "TERM=xterm-256color"},
		Term:   host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
		Limits: host.Limits{MemoryMax: 1 << 30},
		Run:    host.Runtime{Socket: paths.Socket(parentID), BootID: host.BootID()},
		Status: host.Status{State: host.StateStarting, Since: now},
		Wall:   &host.WallRecord{Level: api.LevelNone, Driver: "plain", WorkspaceHost: workDir},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	var wroteDuringFreeze atomic.Bool
	sb := supervisor.NewPlainSandbox(parentID, helperExe, paths.GuestRuntimeDir(parentID))
	supDone := make(chan error, 1)
	go func() {
		supDone <- supervisor.RunWith(parentID, sb, supervisor.Options{
			ForkCopyFunc: func(parent *host.Manifest, cid string, onProgress func() error) error {
				st1, err := os.Stat(writerLog)
				if err != nil {
					return err
				}
				time.Sleep(150 * time.Millisecond)
				st2, err := os.Stat(writerLog)
				if err != nil {
					return err
				}
				if st2.Size() != st1.Size() {
					wroteDuringFreeze.Store(true)
				}
				return host.CopyForkSessionData(parent, cid, onProgress)
			},
		})
	}()
	waitForkSock(t, paths.Socket(parentID))
	defer func() {
		_, _ = host.HolderRequest(parentID, "stop", nil, 5*time.Second)
		select {
		case <-supDone:
		case <-time.After(10 * time.Second):
			t.Error("supervisor did not exit")
		}
	}()

	// Spawn a secondary shell session (which runs in its own PTY / session / PGID)
	// writing continuously to writer.log every 10ms.
	spawnScript := "while true; do printf x >> " + writerLog + "; sleep 0.01; done"
	_, err = host.SpawnInSandbox(api.NewArgs{
		In:   parentID,
		Name: "writer-sh",
		Argv: []string{"/bin/sh", "-c", spawnScript},
		Cols: 80,
		Rows: 24,
	})
	if err != nil {
		t.Fatalf("SpawnInSandbox writer: %v", err)
	}

	// Wait until the writer has produced some bytes.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if fi, err := os.Stat(writerLog); err == nil && fi.Size() >= 3 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	fiBefore, err := os.Stat(writerLog)
	if err != nil || fiBefore.Size() == 0 {
		t.Fatalf("writer did not start writing: err=%v", err)
	}

	// Invoke fork.copy; writer in its own PGID must stop while frozen.
	if _, err := host.HolderRequest(parentID, "fork.copy", host.ForkCopyRequest{Children: []string{childID}}, 10*time.Second); err != nil {
		t.Fatalf("fork.copy failed: %v", err)
	}
	if wroteDuringFreeze.Load() {
		t.Fatal("writer in secondary shell session's own process group kept writing while frozen")
	}

	// Confirm the writer resumed after thaw.
	fiAfterThaw, _ := os.Stat(writerLog)
	resumed := false
	for range 30 {
		time.Sleep(25 * time.Millisecond)
		if fi, err := os.Stat(writerLog); err == nil && fi.Size() > fiAfterThaw.Size() {
			resumed = true
			break
		}
	}
	if !resumed {
		t.Fatal("writer did not resume writing after thaw")
	}
}

// TestSupervisorForkEndToEndTestAgentAndPull runs a full end-to-end fork with
// --count 3 using a test agent script whose Fork command runs on each child:
//   - copies /work files from parent to each child
//   - cold-starts each child with an empty ring (none of parent's output)
//   - expands the parent's agent session ID into each child's Fork script
//   - renames refs/heads/<brand>/<parentID>/work -> refs/heads/<brand>/<childID>/work
//   - each child's commit lands on refs/heads/<brand>/<childID>/work and `pull` fetches it.
func TestSupervisorForkEndToEndTestAgentAndPull(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("freezing a process tree needs Linux cgroups")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	h := hosttest.New(t)
	home := h.Home
	helperExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	// Build a fake test agent script:
	//   parent mode: writes parent-file.txt, prints PARENT-ONLY-OUTPUT, sleeps.
	//   fork mode:   receives forked session ID as $2, checks parent-file.txt,
	//                makes a git commit on HEAD, writes marker, prints CHILD-FORKED-OUTPUT, sleeps.
	agentScript := filepath.Join(home, "fake-agent.sh")
	scriptBody := `#!/bin/sh
set -e
mode="$1"
sid="$2"
if [ "$mode" = "parent" ]; then
  printf 'from-parent\n' > parent-file.txt
  printf 'PARENT-ONLY-OUTPUT-MARKER\n'
  exec sleep 60
fi
if [ "$mode" = "fork" ]; then
  parent_data="$(cat parent-file.txt)"
  branch="$(git rev-parse --abbrev-ref HEAD)"
  printf 'child=%s sid=%s parent=%s branch=%s\n' "$` + brand.Env("SESSION") + `" "$sid" "$parent_data" "$branch" > child-proof.txt
  git add child-proof.txt
  git -c user.name=Test -c user.email=test@example.invalid commit -q -m "commit from child"
  printf 'CHILD-FORKED-OUTPUT sid=%s branch=%s\n' "$sid" "$branch"
  exec sleep 60
fi
`
	if err := os.WriteFile(agentScript, []byte(scriptBody), 0o700); err != nil {
		t.Fatal(err)
	}

	parentID := "e2ep2345"
	parentWork := paths.WorkDir(parentID)
	if err := paths.EnsurePrivateDir(parentWork); err != nil {
		t.Fatal(err)
	}

	runGit := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.invalid",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.invalid",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	runGit(parentWork, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(parentWork, "base.txt"), []byte("base\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(parentWork, "add", "base.txt")
	runGit(parentWork, "commit", "-m", "base")
	baseSHA := runGit(parentWork, "rev-parse", "HEAD")
	parentBranch := brand.Name + "/" + parentID + "/work"
	runGit(parentWork, "checkout", "-b", parentBranch)

	now := time.Now().UTC()
	parent := &host.Manifest{
		Schema: 1, ID: parentID, Name: "auth-fix", CreatedAt: now, HostVersion: version.Version,
		Agent: host.AgentInfo{
			Kind:           "custom",
			Argv:           []string{agentScript, "parent", "orig-conv-99"},
			ForkArgv:       []string{agentScript, "fork", "{agent_session_id}"},
			AgentSessionID: "orig-conv-99",
			IDSource:       "chosen",
		},
		Cwd:       parentWork,
		Env:       []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "TERM=xterm-256color"},
		Term:      host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
		Limits:    host.Limits{MemoryMax: 256 << 20},
		Run:       host.Runtime{Socket: paths.Socket(parentID), BootID: host.BootID()},
		Status:    host.Status{State: host.StateStarting, Since: now},
		SeedHeads: map[string]string{parentWork: baseSHA},
		Pulled:    []string{baseSHA},
		Wall: &host.WallRecord{
			Level:          api.LevelNone,
			Driver:         "plain",
			WorkspaceHost:  parentWork,
			WorkspaceGuest: parentWork,
			Preset:         "locked",
			PolicyTOML:     "[sandbox]\npreset = \"locked\"\n",
		},
	}
	if err := parent.Save(); err != nil {
		t.Fatal(err)
	}

	// Start real egress process with a live session allow rule on parent so we
	// also prove children inherit live policy grants.
	egClient, egStop, err := startTestEgress(t, parentID, "[sandbox]\npreset = \"locked\"\n")
	if err != nil {
		t.Fatalf("startTestEgress: %v", err)
	}
	defer egStop()
	if err := egClient.Allow(context.Background(), "api.fork-grant.example"); err != nil {
		t.Fatalf("egress allow: %v", err)
	}

	// Run parent supervisor in-process with the helper executable.
	sb := supervisor.NewPlainSandbox(parentID, helperExe, paths.GuestRuntimeDir(parentID))
	parentDone := make(chan error, 1)
	go func() {
		parentDone <- supervisor.RunWith(parentID, sb, supervisor.Options{Egress: egClient})
	}()
	waitForkSock(t, paths.Socket(parentID))
	defer func() {
		_, _ = host.HolderRequest(parentID, "stop", nil, 5*time.Second)
		<-parentDone
	}()

	// Wait for parent agent to write parent-file.txt and emit PARENT-ONLY-OUTPUT-MARKER.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(parentWork, "parent-file.txt")); err == nil {
			if raw, perr := host.HolderRequest(parentID, "peek", map[string]any{"bytes": 4096}, 2*time.Second); perr == nil && strings.Contains(string(raw), "PARENT-ONLY-OUTPUT-MARKER") {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
	}

	// Fork --count 3; child supervisors spawn from this test binary via hosttest.Main.
	res, err := host.Fork(api.ForkArgs{ID: parentID, Count: 3, Name: "exp"})
	if err != nil {
		t.Fatalf("host.Fork(--count 3): %v", err)
	}
	if len(res.Children) != 3 {
		t.Fatalf("len(Children) = %d, want 3", len(res.Children))
	}

	for i, ch := range res.Children {
		if ch.Session == nil || ch.Error != nil {
			t.Fatalf("child %d failed: %+v", i, ch)
		}
		cid := ch.Session.ID
		defer func(id string) {
			_, _ = host.Delete(id)
		}(cid)

		if ch.Session.ForkOf != parentID || ch.Session.ForkOfName != "auth-fix" {
			t.Errorf("child %d ForkOf=%q ForkOfName=%q", i, ch.Session.ForkOf, ch.Session.ForkOfName)
		}

		// Wait until child's fork script commits child-proof.txt.
		childWork := paths.WorkDir(cid)
		proofPath := filepath.Join(childWork, "child-proof.txt")
		waitDead := time.Now().Add(8 * time.Second)
		for time.Now().Before(waitDead) {
			if _, serr := os.Stat(proofPath); serr == nil {
				break
			}
			time.Sleep(30 * time.Millisecond)
		}
		proofBytes, err := os.ReadFile(proofPath)
		if err != nil {
			t.Fatalf("child %d missing child-proof.txt: %v", i, err)
		}
		wantBranch := brand.Name + "/" + cid + "/work"
		proof := string(proofBytes)
		if !strings.Contains(proof, "sid=orig-conv-99") || !strings.Contains(proof, "parent=from-parent") || !strings.Contains(proof, "branch="+wantBranch) {
			t.Fatalf("child %d proof = %q, want sid=orig-conv-99, parent=from-parent, branch=%s", i, proof, wantBranch)
		}

		// Check output ring has child's output and NONE of parent's output.
		peekWait := time.Now().Add(5 * time.Second)
		var peekData string
		for time.Now().Before(peekWait) {
			raw, perr := host.HolderRequest(cid, "peek", map[string]any{"bytes": 8192}, 2*time.Second)
			if perr == nil {
				var pr struct {
					Data []byte `json:"data"`
				}
				if json.Unmarshal(raw, &pr) == nil && strings.Contains(string(pr.Data), "CHILD-FORKED-OUTPUT") {
					peekData = string(pr.Data)
					break
				}
			}
			time.Sleep(30 * time.Millisecond)
		}
		if !strings.Contains(peekData, "CHILD-FORKED-OUTPUT") {
			t.Fatalf("child %d peek missing child output: %q", i, peekData)
		}
		if strings.Contains(peekData, "PARENT-ONLY-OUTPUT-MARKER") {
			t.Fatalf("child %d ring leaked parent output: %q", i, peekData)
		}

		// Verify child manifest inherited parent's live policy grant & cleared ForkPending.
		cm, err := host.LoadManifest(cid)
		if err != nil {
			t.Fatalf("load child %d manifest: %v", i, err)
		}
		if cm.ForkPending {
			t.Errorf("child %d ForkPending should be cleared after first start", i)
		}
		if cm.Wall == nil || !strings.Contains(cm.Wall.PolicyTOML, "api.fork-grant.example") {
			t.Errorf("child %d did not inherit live policy grant: %+v", i, cm.Wall)
		}

		// Verify pull.bundle from child fetches its commit on refs/heads/<brand>/<cid>/work!
		hdr, bundleBytes := fetchChildBundle(t, cid, baseSHA)
		if hdr.Error != nil {
			t.Fatalf("child %d pull.bundle error: %+v", i, hdr.Error)
		}
		if hdr.Empty || hdr.Repo == nil || hdr.Repo.Branch != wantBranch || len(bundleBytes) == 0 {
			t.Fatalf("child %d pull.bundle header = %+v len=%d, want branch=%s non-empty", i, hdr, len(bundleBytes), wantBranch)
		}
		bundleFile := filepath.Join(t.TempDir(), "child.bundle")
		if err := os.WriteFile(bundleFile, bundleBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		// Verify the bundle applies cleanly on top of baseSHA in a fresh clone.
		cloneDir := filepath.Join(t.TempDir(), "laptop")
		runGit(parentWork, "clone", "--quiet", parentWork, cloneDir)
		runGit(cloneDir, "bundle", "verify", bundleFile)
		runGit(cloneDir, "fetch", "--no-tags", bundleFile, "refs/heads/"+wantBranch+":refs/remotes/fork/"+cid)
		msg := runGit(cloneDir, "log", "-1", "--format=%s", "refs/remotes/fork/"+cid)
		if msg != "commit from child" {
			t.Fatalf("pulled commit subject = %q, want %q", msg, "commit from child")
		}
	}
}

func startTestEgress(t *testing.T, id, policyTOML string) (*egress.Client, func(), error) {
	t.Helper()
	supConn, egConn := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- egress.RunOnConn(context.Background(), id, egConn, nil)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cl, err := egress.NewClient(ctx, supConn, egress.StartArgs{
		Session:    "test-" + id,
		SessionID:  id,
		PolicyTOML: policyTOML,
	}, nil)
	if err != nil {
		_ = supConn.Close()
		_ = egConn.Close()
		return nil, nil, err
	}
	stop := func() {
		_ = cl.Close()
		_ = supConn.Close()
		_ = egConn.Close()
		<-done
	}
	return cl, stop, nil
}

func fetchChildBundle(t *testing.T, id, base string) (api.PullBundleHeader, []byte) {
	t.Helper()
	conn, err := net.DialTimeout("unix", paths.Socket(id), 3*time.Second)
	if err != nil {
		t.Fatalf("dial child %s socket: %v", id, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	w := proto.NewWriter(conn)
	r := bufio.NewReader(conn)
	if err := w.WriteJSON(proto.THello, proto.Hello{
		Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "bridge",
	}); err != nil {
		t.Fatal(err)
	}
	if f, err := proto.Read(r); err != nil || f.Type != proto.THello {
		t.Fatalf("read hello: %v", err)
	}
	args, _ := json.Marshal(api.PullBundleArgs{Base: base})
	if err := w.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: "pull.bundle", Args: args}); err != nil {
		t.Fatal(err)
	}
	f, err := proto.Read(r)
	if err != nil || f.Type != proto.TResponse {
		t.Fatalf("read pull.bundle response: %v", err)
	}
	var resp proto.Response
	if err := json.Unmarshal(f.Payload, &resp); err != nil || !resp.OK {
		t.Fatalf("pull.bundle response not ok: %+v err=%v", resp, err)
	}
	line, err := r.ReadBytes('\n')
	if err != nil {
		t.Fatalf("read bundle header: %v", err)
	}
	var hdr api.PullBundleHeader
	if err := json.Unmarshal(line, &hdr); err != nil {
		t.Fatalf("decode bundle header: %v", err)
	}
	if hdr.Error != nil || hdr.Empty {
		return hdr, nil
	}
	data, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read bundle bytes: %v", err)
	}
	return hdr, data
}
