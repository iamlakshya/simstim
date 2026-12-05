package supervisor

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func newPulledTestSupervisor(t *testing.T, id string) *Supervisor {
	t.Helper()
	home := testhome.TempDir(t, "pld-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	m := &host.Manifest{
		Schema: 1,
		ID:     id,
		Name:   "pulled-test",
		Agent:  host.AgentInfo{Kind: "shell"},
		Wall:   &host.WallRecord{Level: "process", Driver: "plain"},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	aud, err := openAuditLog(paths.AuditLog(id))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	return &Supervisor{
		id:       id,
		log:      slog.New(slog.DiscardHandler),
		audit:    aud,
		m:        m,
		sessions: map[string]*sandboxSession{id: {id: id, m: m}},
	}
}

func TestHandlePulledSerialisesConcurrentSaveAndRollback(t *testing.T) {
	const id = "pld12345"
	sup := newPulledTestSupervisor(t, id)

	// Block manifest.json so both saves fail.
	mPath := paths.Manifest(id)
	if err := os.Remove(mPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(mPath, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(mPath) })

	oid := "1111111111111111111111111111111111111111"
	rawArgs, _ := json.Marshal(map[string][]string{"commits": {oid}})

	// Hold saveMu so request A blocks inside s.save(false) right after mutating m.Pulled.
	sup.saveMu.Lock()

	respA := make(chan proto.Response, 1)
	go func() {
		var buf bytes.Buffer
		sup.handlePulled(id, proto.NewWriter(&buf), proto.Request{ID: 1, Op: "pulled", Args: rawArgs})
		respA <- readSingleResp(t, &buf)
	}()

	// Wait until request A has appended oid and is waiting on saveMu.
	deadline := time.Now().Add(2 * time.Second)
	for {
		sup.mu.Lock()
		n := len(sup.m.Pulled)
		sup.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			sup.saveMu.Unlock()
			t.Fatal("request A did not reach save stage")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Start concurrent request B with the same OID: it must block behind pulledMu
	// instead of observing A's uncommitted OID and returning OK=true.
	respB := make(chan proto.Response, 1)
	go func() {
		var buf bytes.Buffer
		sup.handlePulled(id, proto.NewWriter(&buf), proto.Request{ID: 2, Op: "pulled", Args: rawArgs})
		respB <- readSingleResp(t, &buf)
	}()

	select {
	case rb := <-respB:
		sup.saveMu.Unlock()
		t.Fatalf("request B returned %+v before request A finished save/rollback", rb)
	case <-time.After(60 * time.Millisecond):
	}

	sup.saveMu.Unlock()

	ra := <-respA
	rb := <-respB
	if ra.OK || ra.Error == nil || ra.Error.Code != "save_failed" {
		t.Fatalf("request A = %+v, want save_failed", ra)
	}
	if rb.OK || rb.Error == nil || rb.Error.Code != "save_failed" {
		t.Fatalf("request B = %+v, want save_failed (must not falsely succeed)", rb)
	}
	sup.mu.Lock()
	rem := len(sup.m.Pulled)
	sup.mu.Unlock()
	if rem != 0 {
		t.Fatalf("m.Pulled len = %d after failed saves, want 0", rem)
	}
}

func TestHandlePulledEnforcesCommitLimitAndManifestSize(t *testing.T) {
	const id = "pld22345"
	sup := newPulledTestSupervisor(t, id)

	// Pre-populate to host.MaxPulledCommits - 1.
	sup.m.Pulled = make([]string, host.MaxPulledCommits-1)
	for i := range sup.m.Pulled {
		sup.m.Pulled[i] = fmt.Sprintf("%040x", i+1)
	}

	// Adding 2 new OIDs crosses host.MaxPulledCommits and must fail without mutating Pulled.
	twoArgs, _ := json.Marshal(map[string][]string{
		"commits": {
			fmt.Sprintf("%040x", host.MaxPulledCommits+10),
			fmt.Sprintf("%040x", host.MaxPulledCommits+11),
		},
	})
	var buf1 bytes.Buffer
	sup.handlePulled(id, proto.NewWriter(&buf1), proto.Request{ID: 1, Op: "pulled", Args: twoArgs})
	r1 := readSingleResp(t, &buf1)
	if r1.OK || r1.Error == nil || r1.Error.Code != "pulled_limit" {
		t.Fatalf("over-limit pulled = %+v, want pulled_limit", r1)
	}
	if len(sup.m.Pulled) != host.MaxPulledCommits-1 {
		t.Fatalf("m.Pulled mutated on rejected over-limit request: len=%d", len(sup.m.Pulled))
	}

	// Adding 1 new OID (plus a duplicate of an existing OID) fits cleanly and remains loadable.
	oneArgs, _ := json.Marshal(map[string][]string{
		"commits": {
			sup.m.Pulled[0],
			fmt.Sprintf("%040x", host.MaxPulledCommits+12),
		},
	})
	var buf2 bytes.Buffer
	sup.handlePulled(id, proto.NewWriter(&buf2), proto.Request{ID: 2, Op: "pulled", Args: oneArgs})
	r2 := readSingleResp(t, &buf2)
	if !r2.OK {
		t.Fatalf("at-limit pulled failed: %+v", r2)
	}
	loaded, err := host.LoadManifest(id)
	if err != nil {
		t.Fatalf("LoadManifest after MaxPulledCommits save: %v", err)
	}
	if len(loaded.Pulled) != host.MaxPulledCommits {
		t.Fatalf("loaded.Pulled len = %d, want %d", len(loaded.Pulled), host.MaxPulledCommits)
	}
}
