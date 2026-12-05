package host

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestHost2HolderSaveDoesNotRegressExitedState(t *testing.T) {
	home := testhome.TempDir(t, "h2save")
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	h := newTestHolder(t, "save2345")
	stale := *h.m
	stale.Status = Status{State: StateWorking, Since: time.Now().UTC()}

	code := 0
	h.m.Status = Status{State: StateExited, Since: time.Now().UTC(), ExitCode: &code, Source: "process"}
	h.exited = true
	if err := h.save(h.m, false); err != nil {
		t.Fatalf("save exited: %v", err)
	}
	// A delayed tick snapshot carrying StateWorking must not overwrite StateExited.
	if err := h.save(&stale, false); err != nil {
		t.Fatalf("save stale: %v", err)
	}
	loaded, err := LoadManifest(h.id)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	if loaded.Status.State != StateExited {
		t.Fatalf("manifest state regressed to %q, want %q", loaded.Status.State, StateExited)
	}
}
