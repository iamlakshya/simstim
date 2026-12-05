package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

// TestLockSessionValidatesIDChecksInodeAndDistinguishesCancel verifies Agy #13.
func TestLockSessionValidatesIDChecksInodeAndDistinguishesCancel(t *testing.T) {
	home := testhome.TempDir(t, "lcks-")
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache"))

	var pe *proto.Error
	if _, err := LockSession("../escape"); !errors.As(err, &pe) || pe.Code != "not_found" {
		t.Fatalf("LockSession(invalid id) = %v, want not_found", err)
	}

	const id = "lcks2345"
	sessDir := paths.SessionDir(id)
	if err := os.MkdirAll(sessDir, 0o700); err != nil {
		t.Fatal(err)
	}
	unlock1, err := LockSession(id)
	if err != nil {
		t.Fatalf("initial LockSession: %v", err)
	}
	// Replace op.lock inode while unlock1 holds the old inode, then release
	// unlock1 while a waiter tries to acquire the lock: waiter must lock the
	// current pathname inode, not the unlinked one.
	lockPath := filepath.Join(sessDir, lockFile)
	if err := os.Remove(lockPath); err != nil {
		unlock1()
		t.Fatal(err)
	}
	if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
		unlock1()
		t.Fatal(err)
	}
	unlock2, err := LockSessionWait(id, 200*time.Millisecond)
	if err != nil {
		unlock1()
		t.Fatalf("LockSessionWait on recreated inode: %v", err)
	}
	// While unlock2 holds the live pathname inode, a third non-waiting lock must
	// see busy.
	if _, err := LockSession(id); !errors.As(err, &pe) || pe.Code != "busy" {
		unlock2()
		unlock1()
		t.Fatalf("concurrent LockSession = %v, want busy", err)
	}
	unlock2()
	unlock1()

	// lockArtefact must distinguish context.Canceled from timeout.
	if err := os.MkdirAll(paths.ArtefactsIncomingDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("a", 64)
	hold, err := lockArtefact(context.Background(), sha)
	if err != nil {
		t.Fatalf("hold lockArtefact: %v", err)
	}
	defer hold()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = lockArtefact(ctx, sha)
	if err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Fatalf("lockArtefact(canceled) = %v, want cancelled message", err)
	}
}
