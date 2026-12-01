package supervisor_test

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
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
	"github.com/iamlakshya/simstim/internal/wall/none"
)

func seedSupervisorManifestWithWall(t *testing.T, id, level, driver string) {
	t.Helper()
	now := time.Now().UTC()
	m := &host.Manifest{
		Schema: 1, ID: id, Name: "test-" + id, CreatedAt: now, HostVersion: version.Version,
		Agent:  host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh", "-c", "sleep 60"}},
		Cwd:    t.TempDir(),
		Env:    []string{"USER=agent"},
		Term:   host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
		Run:    host.Runtime{Socket: paths.Socket(id), BootID: host.BootID()},
		Status: host.Status{State: host.StateStarting, Since: now},
		Wall:   &host.WallRecord{Level: level, Driver: driver, Version: version.Version, At: now},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
}

func TestWalledSupervisorRefusesDebugOpsAndIgnoresDebugEvent(t *testing.T) {
	hosttest.New(t)
	id := host.NewID()
	seedSupervisorManifestWithWall(t, id, api.LevelProcess, "process")

	sb := newFakeSandbox(t)
	done := runSupervisorBG(t, id, sb, supervisor.Options{})
	_, ctlW := startFakeGuestLink(t, sb)
	waitSupervisorRunning(t, id, done)

	// 1. Every debug.* op must be refused with unknown_op on a walled sandbox.
	for _, op := range []string{api.OpDebugStart, api.OpDebugStop, api.OpDebugProfile, api.OpDebugSave} {
		_, err := host.HolderRequest(id, op, map[string]any{"id": id, "kind": "goroutine"}, 2*time.Second)
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "unknown_op" {
			t.Errorf("walled %s = %v, want proto.Error unknown_op", op, err)
		}
	}

	// 2. Forged guest "debug" ctl event must be ignored on a walled sandbox.
	forgedUntil := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := ctlW.WriteJSON(proto.TEvent, guest.Event{
		Type:       "debug",
		Session:    id,
		DebugUntil: &forgedUntil,
	}); err != nil {
		t.Fatalf("send forged debug event: %v", err)
	}
	// Follow with a valid resize event and wait for it to apply so we know the
	// supervisor processed the preceding debug event.
	if err := ctlW.WriteJSON(proto.TEvent, guest.Event{
		Type:    "resize",
		Session: id,
		Cols:    111,
		Rows:    33,
	}); err != nil {
		t.Fatalf("send resize event: %v", err)
	}
	hosttest.WaitFor(t, 3*time.Second, "resized applied in supervisor", func() bool {
		raw, err := host.HolderRequest(id, "info", nil, time.Second)
		if err != nil {
			return false
		}
		var lm host.Manifest
		return json.Unmarshal(raw, &lm) == nil && lm.Term.Cols == 111 && lm.Term.Rows == 33
	})
	rawInfo, err := host.HolderRequest(id, "info", nil, time.Second)
	if err != nil {
		t.Fatalf("HolderRequest(info): %v", err)
	}
	var liveM host.Manifest
	if err := json.Unmarshal(rawInfo, &liveM); err != nil {
		t.Fatalf("decode info manifest: %v", err)
	}
	if liveM.DebugUntil != nil {
		t.Fatalf("walled guest forged live DebugUntil = %v, want nil", liveM.DebugUntil)
	}
	m, err := host.LoadManifest(id)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	if m.DebugUntil != nil {
		t.Fatalf("walled guest forged persisted DebugUntil = %v, want nil", m.DebugUntil)
	}
}

func TestNoneDebugResponseIsSanitized(t *testing.T) {
	hosttest.New(t)
	id := host.NewID()
	seedSupervisorManifestWithWall(t, id, api.LevelNone, none.DriverName)

	sb := newFakeSandbox(t)
	done := runSupervisorBG(t, id, sb, supervisor.Options{})
	sess, _ := startFakeGuestLink(t, sb)
	waitSupervisorRunning(t, id, done)

	go func() {
		for range 2 {
			st, err := sess.Accept(context.Background())
			if err != nil {
				return
			}
			if st.Kind() != link.KindHolder {
				_ = st.Close()
				continue
			}
			r := proto.NewWriter(st)
			br := bufio.NewReader(st)
			f, err := proto.Read(br)
			if err != nil || f.Type != proto.THello {
				_ = st.Close()
				return
			}
			_ = r.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Role: "holder"})
			rf, err := proto.Read(br)
			if err != nil || rf.Type != proto.TRequest {
				_ = st.Close()
				return
			}
			var req proto.Request
			_ = json.Unmarshal(rf.Payload, &req)
			switch req.Op {
			case api.OpDebugStart:
				until := time.Now().UTC().Add(10 * time.Minute).Truncate(time.Second)
				raw, _ := json.Marshal(api.DebugState{
					Categories: []string{"attach\x1b[31m", "net\u202e"},
					Until:      &until,
					File:       "/tmp/debug\x1b[31m\u202e.jsonl",
				})
				_ = r.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: raw})
			case api.OpDebugProfile:
				raw, _ := json.Marshal(api.DebugFile{
					Path: "/tmp/prof\x1b[31m\u202e.pprof",
					Size: 42,
				})
				_ = r.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: raw})
			}
			_ = st.Close()
		}
	}()

	rawStart, err := host.HolderRequest(id, api.OpDebugStart, api.DebugStartArgs{ID: id}, 3*time.Second)
	if err != nil {
		t.Fatalf("debug.start: %v", err)
	}
	var ds api.DebugState
	if err := json.Unmarshal(rawStart, &ds); err != nil {
		t.Fatalf("decode DebugState: %v", err)
	}
	if strings.ContainsAny(ds.File, "\x1b\u202e") {
		t.Fatalf("uncleaned DebugState.File = %q", ds.File)
	}
	for _, c := range ds.Categories {
		if strings.ContainsAny(c, "\x1b\u202e") {
			t.Fatalf("uncleaned DebugState.Categories = %q", ds.Categories)
		}
	}

	rawProf, err := host.HolderRequest(id, api.OpDebugProfile, api.DebugProfileArgs{ID: id, Kind: "goroutine"}, 3*time.Second)
	if err != nil {
		t.Fatalf("debug.profile: %v", err)
	}
	var df api.DebugFile
	if err := json.Unmarshal(rawProf, &df); err != nil {
		t.Fatalf("decode DebugFile: %v", err)
	}
	if strings.ContainsAny(df.Path, "\x1b\u202e") || df.Size != 42 {
		t.Fatalf("unexpected DebugFile = %+v", df)
	}
}

func TestNoneUploadRejectsOversizedChunkSpoofingCommitSentinel(t *testing.T) {
	hosttest.New(t)
	id := host.NewID()
	seedSupervisorManifestWithWall(t, id, api.LevelNone, none.DriverName)

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	sb := supervisor.NewNoneSandbox(id, exe)
	done := runSupervisorBG(t, id, sb, supervisor.Options{})
	waitSupervisorRunning(t, id, done)

	conn, r, w := dialSupervisor(t, id)
	defer conn.Close()

	// Declare u.Size = 4, then send 4 payload bytes plus an immediate 'C' byte
	// attempting to spoof the guest's sync-mode commit sentinel.
	const reqID = uint64(7)
	declared := []byte("ABCD")
	spoofed := append(append([]byte(nil), declared...), 'C')
	sum := sha256.Sum256(spoofed)

	if err := w.WriteJSON(proto.TUploadBegin, proto.UploadBegin{
		ID:      reqID,
		Session: id,
		Name:    "spoof.png",
		Size:    int64(len(declared)),
	}); err != nil {
		t.Fatalf("write TUploadBegin: %v", err)
	}
	// Sync mode acknowledges readiness with TPong before chunks.
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	f, err := proto.Read(r)
	if err != nil || f.Type != proto.TPong {
		t.Fatalf("expected TPong ready ack, got type=%v err=%v", f.Type, err)
	}

	if err := w.Write(proto.TUploadChunk, proto.EncodeChunk(reqID, spoofed)); err != nil {
		t.Fatalf("write oversized TUploadChunk: %v", err)
	}
	_ = w.WriteJSON(proto.TUploadEnd, proto.UploadEnd{ID: reqID, SHA256: hex.EncodeToString(sum[:])})

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	rf, err := proto.Read(r)
	if err != nil || rf.Type != proto.TResponse {
		t.Fatalf("expected TResponse error, got type=%v err=%v", rf.Type, err)
	}
	var resp proto.Response
	if err := json.Unmarshal(rf.Payload, &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.OK || resp.Error == nil || resp.Error.Code != "upload" {
		t.Fatalf("oversized upload response = %+v, want upload error", resp)
	}

	// Verify zero files were committed or left behind in paste/.
	hosttest.WaitFor(t, 3*time.Second, "paste dir empty after aborted upload", func() bool {
		entries, err := os.ReadDir(paths.PasteDir(id))
		return os.IsNotExist(err) || (err == nil && len(entries) == 0)
	})
}
