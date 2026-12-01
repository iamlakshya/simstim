package supervisor_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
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
