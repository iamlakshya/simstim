package host

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
)

func listenCountingSupervisorSpawn(t *testing.T, primaryID string) *atomic.Int32 {
	t.Helper()
	sock := paths.Socket(primaryID)
	if err := paths.EnsurePrivateDir(filepath.Dir(sock)); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(sock)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var count atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				w := proto.NewWriter(c)
				if _, err := proto.Read(r); err != nil {
					return
				}
				_ = w.WriteJSON(proto.THello, proto.Hello{
					Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "holder",
				})
				fr, err := proto.Read(r)
				if err != nil {
					return
				}
				var req proto.Request
				if json.Unmarshal(fr.Payload, &req) != nil {
					return
				}
				if req.Op == api.OpSpawn {
					count.Add(1)
					var sr SpawnSocketRequest
					_ = json.Unmarshal(req.Args, &sr)
					sr.Manifest.Status = Status{State: StateWorking, Since: time.Now().UTC()}
					raw, _ := json.Marshal(sr.Manifest)
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: raw})
					return
				}
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true})
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
		_ = os.Remove(sock)
	})
	return &count
}

func TestWakeSandboxChildrenLocksChildSkipsDeletedAndChecksSaveError(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))

	now := time.Now().UTC()
	pID := NewID()
	busyChildID := NewID()
	skipChildID := NewID()
	okChildID := NewID()
	saveErrChildID := NewID()

	save := func(m *Manifest) {
		t.Helper()
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}
	}
	primary := &Manifest{
		Schema: 1, ID: pID, Name: "primary", CreatedAt: now,
		Agent: AgentInfo{Kind: "claude", Argv: []string{"claude"}}, Cwd: "/work",
		Status: Status{State: StateWorking, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	save(primary)
	for i, item := range []struct {
		id, name string
	}{
		{busyChildID, "child-busy"},
		{skipChildID, "child-skip"},
		{okChildID, "child-ok"},
	} {
		save(&Manifest{
			Schema: 1, ID: item.id, Name: item.name, SandboxOf: pID,
			CreatedAt: now.Add(time.Duration(i+1) * time.Second),
			Agent:     AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}}, Cwd: "/work",
			Status: Status{State: StateStopped, Since: now},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
		})
	}

	spawnCount := listenCountingSupervisorSpawn(t, pID)

	// Hold busyChildID's operation lock so wakeSandboxChildren must skip it without touching its manifest.
	unlockBusy, err := lockSession(busyChildID)
	if err != nil {
		t.Fatalf("lockSession(busyChild): %v", err)
	}
	defer unlockBusy()

	wakeSandboxChildren(pID, skipChildID)

	// A child whose manifest Save() fails must not call OpSpawn and must report the error.
	save(&Manifest{
		Schema: 1, ID: saveErrChildID, Name: "child-save-err", SandboxOf: pID,
		CreatedAt: now.Add(5 * time.Second),
		Agent:     AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}}, Cwd: "/work",
		Status: Status{State: StateStopped, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})
	wakeSandboxChildWith(pID, primary, saveErrChildID, func(*Manifest) error {
		return errors.New("disk full")
	})

	// Calling wakeSandboxChild on an already-deleted child must not recreate its directory.
	deletedID := NewID()
	wakeSandboxChild(pID, primary, deletedID)
	if _, err := os.Stat(paths.SessionDir(deletedID)); !os.IsNotExist(err) {
		t.Fatalf("deleted child directory recreated (stat err=%v)", err)
	}

	if got := spawnCount.Load(); got != 1 {
		t.Fatalf("OpSpawn count = %d, want 1", got)
	}
	busyAfter, err := LoadManifest(busyChildID)
	if err != nil || busyAfter.Status.State != StateStopped {
		t.Fatalf("busy child state = %+v err=%v, want stopped", busyAfter, err)
	}
	skipAfter, err := LoadManifest(skipChildID)
	if err != nil || skipAfter.Status.State != StateStopped {
		t.Fatalf("skipped child state = %+v err=%v, want stopped", skipAfter, err)
	}
	okAfter, err := LoadManifest(okChildID)
	if err != nil || okAfter.Status.State != StateWorking {
		t.Fatalf("ok child state = %+v err=%v, want working", okAfter, err)
	}
	saveErrAfter, err := LoadManifest(saveErrChildID)
	if err != nil || saveErrAfter.Status.State != StateStopped {
		t.Fatalf("save-error child state = %+v err=%v, want stopped", saveErrAfter, err)
	}
	logRaw, err := os.ReadFile(paths.HolderLog(pID))
	if err != nil || !strings.Contains(string(logRaw), "failed to save manifest") {
		t.Fatalf("primary holder.log missing save-error warning: err=%v log=%q", err, string(logRaw))
	}
}

func TestLoginEnvContextRejectsOverflowAfterMarkerAndTruncatedOutput(t *testing.T) {
	dir := t.TempDir()
	// Shell prints start marker, one env entry, and then floods >2 MiB so the
	// capped buffer overflows after the marker.
	overflowShell := filepath.Join(dir, "overflow-after-marker.sh")
	script := `#!/bin/sh
while [ "$#" -gt 1 ]; do shift; done
eval "$1"
dd if=/dev/zero bs=65536 count=40 2>/dev/null | tr '\0' 'B'
`
	if err := os.WriteFile(overflowShell, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHELL", overflowShell)

	if _, err := LoginEnvContext(context.Background(), 3*time.Second); err == nil {
		t.Fatal("LoginEnvContext succeeded despite stdout overflow after marker")
	}

	// Pure parser rejects missing end marker and trailing unterminated entries.
	const startM, endM = "__START__", "__END__"
	if _, err := parseLoginEnvOutput([]byte(startM+"A=1\x00B=2"), startM, endM); err == nil {
		t.Fatal("parseLoginEnvOutput accepted output without end marker")
	}
	if _, err := parseLoginEnvOutput([]byte(startM+"A=1\x00B=partial"+endM), startM, endM); err == nil {
		t.Fatal("parseLoginEnvOutput accepted trailing unterminated entry")
	}
	got, err := parseLoginEnvOutput([]byte("noise"+startM+"A=1\x00B=two\x00"+endM+"tail"), startM, endM)
	if err != nil {
		t.Fatalf("parseLoginEnvOutput valid: %v", err)
	}
	if strings.Join(got, ",") != "A=1,B=two" {
		t.Fatalf("parseLoginEnvOutput = %v, want [A=1 B=two]", got)
	}
}

func TestAgentsDiskEnsureKindUsesAgentTableNotLiteralNames(t *testing.T) {
	cases := []struct {
		name string
		m    *Manifest
		want string
	}{
		{"nil manifest", nil, ""},
		{"empty kind", &Manifest{Agent: AgentInfo{}}, ""},
		{"known agent", &Manifest{Agent: AgentInfo{Kind: "claude"}}, "claude"},
		{"shell row from table", &Manifest{Agent: AgentInfo{Kind: "shell"}}, ""},
		{"custom command with unknown kind", &Manifest{Agent: AgentInfo{Kind: "custom", Command: []string{"/bin/sh"}}}, ""},
		{"custom command with known kind", &Manifest{Agent: AgentInfo{Kind: "claude", Command: []string{"my-wrapper"}}}, ""},
		{"legacy unknown kind", &Manifest{Agent: AgentInfo{Kind: "custom"}}, ""},
	}
	for _, tc := range cases {
		if got := agentsDiskEnsureKind(tc.m); got != tc.want {
			t.Errorf("%s: agentsDiskEnsureKind() = %q, want %q", tc.name, got, tc.want)
		}
	}
}
