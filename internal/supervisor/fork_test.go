package supervisor_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/supervisor"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall/chv"
)

func waitForkSock(t *testing.T, sock string) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("unix", sock, 200*time.Millisecond); err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("socket %s did not open in time", sock)
}

func TestSupervisorForkMicroVMFreezeRenewalAndFailure(t *testing.T) {
	t.Run("renews_freeze_during_long_copy_and_thaws", func(t *testing.T) {
		hosttest.New(t)

		parentID := "mvma2345"
		childID := "mvm23456"
		now := time.Now().UTC()
		m := &host.Manifest{
			Schema: 1, ID: parentID, Name: "vm-parent", CreatedAt: now, HostVersion: version.Version,
			Agent:  host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			Cwd:    "/work",
			Term:   host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
			Limits: host.Limits{MemoryMax: 1 << 30},
			Run:    host.Runtime{Socket: paths.Socket(parentID), BootID: host.BootID()},
			Status: host.Status{State: host.StateStarting, Since: now},
			Wall:   &host.WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName, Version: "test"},
		}
		if err := paths.EnsurePrivateDir(paths.SessionDir(parentID)); err != nil {
			t.Fatal(err)
		}
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}

		sb := newFakeSandbox(t)
		var freezeCalls, thawCalls atomic.Int32
		var mu sync.Mutex
		var freezeReqs []guest.FreezeReq

		go func() {
			sess := link.New(sb.guestConn, link.Guest, link.Options{})
			defer sess.Close()
			ctl, err := sess.Accept(context.Background())
			if err != nil {
				return
			}
			defer ctl.Close()
			r := bufio.NewReader(ctl)
			w := proto.NewWriter(ctl)
			for {
				f, err := proto.Read(r)
				if err != nil {
					return
				}
				if f.Type != proto.TRequest {
					continue
				}
				var req proto.Request
				if json.Unmarshal(f.Payload, &req) != nil {
					continue
				}
				switch req.Op {
				case "start":
					res, _ := json.Marshal(guest.StartResp{HolderPID: 100, AgentPID: 101, Cols: 80, Rows: 24})
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
				case "freeze":
					var a guest.FreezeReq
					_ = json.Unmarshal(req.Args, &a)
					mu.Lock()
					freezeReqs = append(freezeReqs, a)
					mu.Unlock()
					n := freezeCalls.Add(1)
					res, _ := json.Marshal(guest.FreezeResp{Frozen: true, MaxMS: a.MaxMS, Renewed: n > 1})
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
				case "thaw":
					thawCalls.Add(1)
					res, _ := json.Marshal(map[string]bool{"thawed": true})
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
				case "stop":
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{}`)})
					_ = sb.Kill()
					return
				}
			}
		}()

		supDone := make(chan error, 1)
		go func() {
			supDone <- supervisor.RunWith(parentID, sb, supervisor.Options{
				ForkFreezeMaxMS: 80,
				ForkCopyFunc: func(_ *host.Manifest, cid string, onProgress func() error) error {
					if err := paths.EnsurePrivateDir(paths.SessionDir(cid)); err != nil {
						return err
					}
					// Simulate a copy that outlasts max_ms (80ms) by >2.5x.
					for range 5 {
						time.Sleep(45 * time.Millisecond)
						if onProgress != nil {
							if err := onProgress(); err != nil {
								return err
							}
						}
					}
					return os.WriteFile(filepath.Join(paths.SessionDir(cid), "disk.img"), []byte("copied-disk"), 0o600)
				},
			})
		}()
		waitForkSock(t, paths.Socket(parentID))
		defer func() {
			_, _ = host.HolderRequest(parentID, "stop", nil, 3*time.Second)
			select {
			case <-supDone:
			case <-time.After(5 * time.Second):
				t.Error("supervisor did not exit")
			}
		}()

		raw, err := host.HolderRequest(parentID, "fork.copy", host.ForkCopyRequest{Children: []string{childID}}, 5*time.Second)
		if err != nil {
			t.Fatalf("fork.copy failed: %v", err)
		}
		var resp host.ForkCopyResponse
		if err := json.Unmarshal(raw, &resp); err != nil || !resp.Copied {
			t.Fatalf("fork.copy resp = %s err=%v", string(raw), err)
		}
		if got := freezeCalls.Load(); got < 3 {
			t.Fatalf("freezeCalls = %d, want >= 3 (initial freeze + >=2 renewals)", got)
		}
		mu.Lock()
		reqsCopy := append([]guest.FreezeReq(nil), freezeReqs...)
		mu.Unlock()
		if len(reqsCopy) < 3 || reqsCopy[0].Renew || !reqsCopy[1].Renew {
			t.Fatalf("freezeReqs = %+v, want initial Renew=false followed by Renew=true", reqsCopy)
		}
		if got := thawCalls.Load(); got != 1 {
			t.Fatalf("thawCalls = %d, want 1", got)
		}
		b, err := os.ReadFile(filepath.Join(paths.SessionDir(childID), "disk.img"))
		if err != nil || string(b) != "copied-disk" {
			t.Fatalf("copied disk.img = %q err=%v", string(b), err)
		}
	})

	t.Run("failed_renewal_deletes_unfinished_copies", func(t *testing.T) {
		hosttest.New(t)

		parentID := "mvm34567"
		childA := "mvm45672"
		childB := "mvm56723"
		now := time.Now().UTC()
		m := &host.Manifest{
			Schema: 1, ID: parentID, Name: "vm-fail", CreatedAt: now, HostVersion: version.Version,
			Agent:  host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			Cwd:    "/work",
			Term:   host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
			Limits: host.Limits{MemoryMax: 1 << 30},
			Run:    host.Runtime{Socket: paths.Socket(parentID), BootID: host.BootID()},
			Status: host.Status{State: host.StateStarting, Since: now},
			Wall:   &host.WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName, Version: "test"},
		}
		if err := paths.EnsurePrivateDir(paths.SessionDir(parentID)); err != nil {
			t.Fatal(err)
		}
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}

		sb := newFakeSandbox(t)
		var freezeCalls, thawCalls atomic.Int32
		go func() {
			sess := link.New(sb.guestConn, link.Guest, link.Options{})
			defer sess.Close()
			ctl, err := sess.Accept(context.Background())
			if err != nil {
				return
			}
			defer ctl.Close()
			r := bufio.NewReader(ctl)
			w := proto.NewWriter(ctl)
			for {
				f, err := proto.Read(r)
				if err != nil {
					return
				}
				if f.Type != proto.TRequest {
					continue
				}
				var req proto.Request
				if json.Unmarshal(f.Payload, &req) != nil {
					continue
				}
				switch req.Op {
				case "start":
					res, _ := json.Marshal(guest.StartResp{HolderPID: 100, AgentPID: 101, Cols: 80, Rows: 24})
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
				case "freeze":
					if freezeCalls.Add(1) == 1 {
						res, _ := json.Marshal(guest.FreezeResp{Frozen: true, MaxMS: 60})
						_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
					} else {
						// Fail the first renewal.
						_ = w.WriteJSON(proto.TResponse, proto.Response{
							ID:    req.ID,
							Error: &proto.Error{Code: "freeze_failed", Message: "guest renewal refused"},
						})
					}
				case "thaw":
					thawCalls.Add(1)
					res, _ := json.Marshal(map[string]bool{"thawed": true})
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
				case "stop":
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{}`)})
					_ = sb.Kill()
					return
				}
			}
		}()

		supDone := make(chan error, 1)
		go func() {
			supDone <- supervisor.RunWith(parentID, sb, supervisor.Options{
				ForkFreezeMaxMS: 60,
				ForkCopyFunc: func(_ *host.Manifest, cid string, onProgress func() error) error {
					if err := paths.EnsurePrivateDir(paths.SessionDir(cid)); err != nil {
						return err
					}
					if err := os.WriteFile(filepath.Join(paths.SessionDir(cid), "partial.img"), []byte("partial"), 0o600); err != nil {
						return err
					}
					for range 10 {
						time.Sleep(25 * time.Millisecond)
						if onProgress != nil {
							if err := onProgress(); err != nil {
								return err
							}
						}
					}
					return nil
				},
			})
		}()
		waitForkSock(t, paths.Socket(parentID))
		defer func() {
			_, _ = host.HolderRequest(parentID, "stop", nil, 3*time.Second)
			<-supDone
		}()

		_, err := host.HolderRequest(parentID, "fork.copy", host.ForkCopyRequest{Children: []string{childA, childB}}, 5*time.Second)
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "freeze_failed" {
			t.Fatalf("fork.copy err = %v, want freeze_failed", err)
		}
		for _, cid := range []string{childA, childB} {
			if _, statErr := os.Stat(paths.SessionDir(cid)); !os.IsNotExist(statErr) {
				t.Fatalf("unfinished copy directory for %s still exists: %v", cid, statErr)
			}
		}
		if thawCalls.Load() != 1 {
			t.Fatalf("thawCalls = %d, want 1", thawCalls.Load())
		}
	})

	t.Run("renewal_returning_renewed_false_deletes_unfinished_copies", func(t *testing.T) {
		hosttest.New(t)

		parentID := "mvm67234"
		childA := "mvm72345"
		childB := "mvm23457"
		now := time.Now().UTC()
		m := &host.Manifest{
			Schema: 1, ID: parentID, Name: "vm-lapse", CreatedAt: now, HostVersion: version.Version,
			Agent:  host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			Cwd:    "/work",
			Term:   host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
			Limits: host.Limits{MemoryMax: 1 << 30},
			Run:    host.Runtime{Socket: paths.Socket(parentID), BootID: host.BootID()},
			Status: host.Status{State: host.StateStarting, Since: now},
			Wall:   &host.WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName, Version: "test"},
		}
		if err := paths.EnsurePrivateDir(paths.SessionDir(parentID)); err != nil {
			t.Fatal(err)
		}
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}

		sb := newFakeSandbox(t)
		var freezeCalls, thawCalls atomic.Int32
		var sawRenewFlag atomic.Bool
		go func() {
			sess := link.New(sb.guestConn, link.Guest, link.Options{})
			defer sess.Close()
			ctl, err := sess.Accept(context.Background())
			if err != nil {
				return
			}
			defer ctl.Close()
			r := bufio.NewReader(ctl)
			w := proto.NewWriter(ctl)
			for {
				f, err := proto.Read(r)
				if err != nil {
					return
				}
				if f.Type != proto.TRequest {
					continue
				}
				var req proto.Request
				if json.Unmarshal(f.Payload, &req) != nil {
					continue
				}
				switch req.Op {
				case "start":
					res, _ := json.Marshal(guest.StartResp{HolderPID: 100, AgentPID: 101, Cols: 80, Rows: 24})
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
				case "freeze":
					var a guest.FreezeReq
					_ = json.Unmarshal(req.Args, &a)
					if freezeCalls.Add(1) > 1 && a.Renew {
						sawRenewFlag.Store(true)
					}
					// Simulate an auto-thaw lapse where Renewed is false.
					res, _ := json.Marshal(guest.FreezeResp{Frozen: true, MaxMS: 60, Renewed: false})
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
				case "thaw":
					thawCalls.Add(1)
					res, _ := json.Marshal(map[string]bool{"thawed": true})
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
				case "stop":
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{}`)})
					_ = sb.Kill()
					return
				}
			}
		}()

		supDone := make(chan error, 1)
		go func() {
			supDone <- supervisor.RunWith(parentID, sb, supervisor.Options{
				ForkFreezeMaxMS: 60,
				ForkCopyFunc: func(_ *host.Manifest, cid string, onProgress func() error) error {
					if err := paths.EnsurePrivateDir(paths.SessionDir(cid)); err != nil {
						return err
					}
					if err := os.WriteFile(filepath.Join(paths.SessionDir(cid), "partial.img"), []byte("partial"), 0o600); err != nil {
						return err
					}
					for range 10 {
						time.Sleep(25 * time.Millisecond)
						if onProgress != nil {
							if err := onProgress(); err != nil {
								return err
							}
						}
					}
					return nil
				},
			})
		}()
		waitForkSock(t, paths.Socket(parentID))
		defer func() {
			_, _ = host.HolderRequest(parentID, "stop", nil, 3*time.Second)
			<-supDone
		}()

		_, err := host.HolderRequest(parentID, "fork.copy", host.ForkCopyRequest{Children: []string{childA, childB}}, 5*time.Second)
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "freeze_failed" {
			t.Fatalf("fork.copy err = %v, want freeze_failed when Renewed=false", err)
		}
		if !sawRenewFlag.Load() {
			t.Fatal("renewal request did not set Renew=true")
		}
		for _, cid := range []string{childA, childB} {
			if _, statErr := os.Stat(paths.SessionDir(cid)); !os.IsNotExist(statErr) {
				t.Fatalf("unfinished copy directory for %s still exists: %v", cid, statErr)
			}
		}
		if thawCalls.Load() != 1 {
			t.Fatalf("thawCalls = %d, want 1", thawCalls.Load())
		}
	})
}

// TestSupervisorForkFreezesShellWriterInOwnProcessGroup proves that freezing a
// running sandbox stops a writer running in a secondary shell session's own
// process group during the copy, and resumes it after thaw (isolation plan P5.1).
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

func TestSupervisorForkLayeredParentInheritsLocksProfilesAndActiveGrants(t *testing.T) {
	hosttest.New(t)

	parentID := "lypa2345"
	childID := "lych2345"
	now := time.Now().UTC()
	future := now.Add(30 * time.Minute)
	past := now.Add(-5 * time.Minute)

	parent := &host.Manifest{
		Schema:       1,
		ID:           parentID,
		Name:         "layered-src",
		CreatedAt:    now,
		HostVersion:  version.Version,
		RepoSections: []string{"github.com/org/repo"},
		Agent:        host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:          "/work",
		Term:         host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
		Limits:       host.Limits{MemoryMax: 1 << 30},
		Run:          host.Runtime{Socket: paths.Socket(parentID), BootID: host.BootID()},
		Status:       host.Status{State: host.StateStarting, Since: now},
		Wall: &host.WallRecord{
			Level:          api.LevelProcess,
			Driver:         "process",
			Version:        "test",
			WorkspaceHost:  paths.WorkDir(parentID),
			WorkspaceGuest: "/work",
			Profile:        "strict",
		},
		Layers: []api.Layer{
			{
				Kind: api.LayerAll,
				Lock: &api.Lock{Deny: []string{"locked.evil.example"}},
			},
			{
				Kind:    api.LayerProfile,
				Name:    "strict",
				Sandbox: &api.LayerSandbox{Preset: "locked"},
				Network: &api.LayerNetwork{Allow: []string{"profile.allowed.example"}},
			},
			{
				Kind: api.LayerSession,
				Rules: []api.Rule{
					{ID: "g111111", Action: "allow", Door: "net", Target: "persist.session.example", Layer: api.LayerSession},
					{ID: "g222222", Action: "allow", Door: "net", Target: "future.timed.example", Layer: api.LayerSession, ExpiresAt: &future},
					{ID: "g333333", Action: "allow", Door: "net", Target: "expired.timed.example", Layer: api.LayerSession, ExpiresAt: &past},
					{ID: "g444444", Action: "allow", Door: "net", Target: "once.only.example", Layer: api.LayerSession, Once: true},
				},
			},
		},
	}
	if err := paths.EnsurePrivateDir(paths.WorkDir(parentID)); err != nil {
		t.Fatal(err)
	}
	if err := parent.Save(); err != nil {
		t.Fatal(err)
	}

	inProcEgressStarter := func(ctx context.Context, id string, args egress.StartArgs, sink egress.AuditSink) (*egress.Client, func(), error) {
		supConn, egConn := net.Pipe()
		done := make(chan error, 1)
		egCtx := context.WithoutCancel(ctx)
		go func() { done <- egress.RunOnConn(egCtx, id, egConn, nil) }()
		cl, err := egress.NewClient(ctx, supConn, args, sink)
		if err != nil {
			_ = supConn.Close()
			_ = egConn.Close()
			return nil, nil, err
		}
		return cl, func() {
			_ = cl.Close()
			_ = supConn.Close()
			_ = egConn.Close()
			<-done
		}, nil
	}

	startFakeGuest := func(sb *fakeSandbox) {
		go func() {
			sess := link.New(sb.guestConn, link.Guest, link.Options{})
			defer sess.Close()
			ctl, err := sess.Accept(context.Background())
			if err != nil {
				return
			}
			defer ctl.Close()
			r := bufio.NewReader(ctl)
			w := proto.NewWriter(ctl)
			for {
				f, err := proto.Read(r)
				if err != nil {
					return
				}
				if f.Type != proto.TRequest {
					continue
				}
				var req proto.Request
				if json.Unmarshal(f.Payload, &req) != nil {
					continue
				}
				switch req.Op {
				case "start":
					res, _ := json.Marshal(guest.StartResp{HolderPID: 100, AgentPID: 101, Cols: 80, Rows: 24})
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
				case "stop":
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{}`)})
					_ = sb.Kill()
					return
				}
			}
		}()
	}

	parentSB := newFakeSandbox(t)
	startFakeGuest(parentSB)
	parentEgressCh := make(chan *egress.Client, 1)
	parentSupDone := make(chan error, 1)
	go func() {
		parentSupDone <- supervisor.RunWith(parentID, parentSB, supervisor.Options{
			EgressStarter: func(ctx context.Context, id string, args egress.StartArgs, sink egress.AuditSink) (*egress.Client, func(), error) {
				cl, stop, err := inProcEgressStarter(ctx, id, args, sink)
				if err == nil {
					parentEgressCh <- cl
				}
				return cl, stop, err
			},
		})
	}()
	waitForkSock(t, paths.Socket(parentID))
	defer func() {
		_, _ = host.HolderRequest(parentID, "stop", nil, 3*time.Second)
		<-parentSupDone
	}()
	var parentEgress *egress.Client
	select {
	case parentEgress = <-parentEgressCh:
	case <-time.After(5 * time.Second):
		t.Fatal("parent egress did not start")
	}

	// Add a live session grant and a live --once grant directly in the parent's egress.
	ectx, ecancel := context.WithTimeout(context.Background(), 5*time.Second)
	if _, err := parentEgress.AllowWithOptions(ectx, egress.TargetArgs{Target: "live.hold.example"}); err != nil {
		ecancel()
		t.Fatalf("allow live.hold.example: %v", err)
	}
	if _, err := parentEgress.AllowWithOptions(ectx, egress.TargetArgs{Target: "live.once.example", Once: true}); err != nil {
		ecancel()
		t.Fatalf("allow live.once.example: %v", err)
	}
	ecancel()

	raw, err := host.HolderRequest(parentID, "fork.copy", host.ForkCopyRequest{Children: []string{childID}}, 5*time.Second)
	if err != nil {
		t.Fatalf("fork.copy: %v", err)
	}
	var copyResp host.ForkCopyResponse
	if err := json.Unmarshal(raw, &copyResp); err != nil || !copyResp.Copied || len(copyResp.Layers) == 0 {
		t.Fatalf("fork.copy resp = %s err=%v", string(raw), err)
	}

	// Build child manifest with returned layers and boot child supervisor via real initEgress().
	child := &host.Manifest{
		Schema:       1,
		ID:           childID,
		Name:         "layered-child",
		CreatedAt:    now,
		HostVersion:  version.Version,
		RepoSections: append([]string(nil), parent.RepoSections...),
		ForkOf:       parentID,
		ForkOfName:   parent.Name,
		Agent:        host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:          "/work",
		Term:         host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
		Limits:       host.Limits{MemoryMax: 1 << 30},
		Run:          host.Runtime{Socket: paths.Socket(childID), BootID: host.BootID()},
		Status:       host.Status{State: host.StateStarting, Since: now},
		Wall: &host.WallRecord{
			Level:          api.LevelProcess,
			Driver:         "process",
			Version:        "test",
			WorkspaceHost:  paths.WorkDir(childID),
			WorkspaceGuest: "/work",
			Profile:        "strict",
		},
	}
	host.ApplyForkPolicyLayers(child, copyResp.Layers)
	if err := child.Save(); err != nil {
		t.Fatal(err)
	}

	childSB := newFakeSandbox(t)
	startFakeGuest(childSB)
	childSupDone := make(chan error, 1)
	go func() {
		childSupDone <- supervisor.RunWith(childID, childSB, supervisor.Options{
			EgressStarter: inProcEgressStarter,
		})
	}()
	waitForkSock(t, paths.Socket(childID))
	defer func() {
		_, _ = host.HolderRequest(childID, "stop", nil, 3*time.Second)
		<-childSupDone
	}()

	polRaw, err := host.HolderRequest(childID, "policy.ls", nil, 5*time.Second)
	if err != nil {
		t.Fatalf("child policy.ls: %v", err)
	}
	var snap api.PolicySnapshot
	if err := json.Unmarshal(polRaw, &snap); err != nil {
		t.Fatalf("decode child policy snapshot: %v", err)
	}
	if snap.Preset != "locked" || snap.Profile != "strict" {
		t.Errorf("child preset=%q profile=%q, want locked/strict", snap.Preset, snap.Profile)
	}
	targets := map[string]api.PolicyRule{}
	for _, r := range snap.Rules {
		targets[r.Target] = r
	}
	for _, want := range []string{"locked.evil.example", "profile.allowed.example", "persist.session.example", "future.timed.example", "live.hold.example"} {
		if _, ok := targets[want]; !ok {
			t.Errorf("child live egress missing inherited rule %q; rules=%+v", want, snap.Rules)
		}
	}
	if r := targets["locked.evil.example"]; !strings.HasPrefix(r.Layer, "lock:") || r.Action != "deny" {
		t.Errorf("locked rule = %+v, want lock:* deny", r)
	}
	for _, forbid := range []string{"expired.timed.example", "once.only.example", "live.once.example"} {
		if _, ok := targets[forbid]; ok {
			t.Errorf("child live egress must not inherit %q; rules=%+v", forbid, snap.Rules)
		}
	}
}
