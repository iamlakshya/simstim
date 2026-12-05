package host

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
)

func TestUnwalledStartAndDeferredSaveEnforcePurgeDrainUnderPlaceLock(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(home, "run"))

	unlock, err := lockPlace()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeDrainMark(DrainReasonPurge); err != nil {
		unlock()
		t.Fatal(err)
	}

	m1 := &Manifest{
		Schema:    1,
		ID:        "unwp2345",
		Name:      "unwalled-purge",
		CreatedAt: time.Now().UTC(),
		Agent:     AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
	}
	done := make(chan error, 1)
	go func() {
		_, err := saveDeferredSession(m1)
		done <- err
	}()
	select {
	case err := <-done:
		unlock()
		t.Fatalf("saveDeferredSession bypassed place.lock: %v", err)
	case <-time.After(60 * time.Millisecond):
	}
	unlock()
	if err := <-done; !isProtoErrorCode(err, api.CodeDraining) {
		t.Fatalf("saveDeferredSession under purge drain = %v, want draining", err)
	}
	if exists(paths.Manifest(m1.ID)) {
		t.Fatal("saveDeferredSession persisted manifest despite purge drain")
	}

	m2 := &Manifest{
		Schema:    1,
		ID:        "unws2345",
		Name:      "unwalled-start-purge",
		CreatedAt: time.Now().UTC(),
		Agent:     AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
	}
	if _, err := startSession(m2, nil); !isProtoErrorCode(err, api.CodeDraining) {
		t.Fatalf("startSession(unwalled) under purge drain = %v, want draining", err)
	}
	if exists(paths.SessionDir(m2.ID)) {
		t.Fatal("startSession(unwalled) left session dir behind on purge drain refusal")
	}
}
