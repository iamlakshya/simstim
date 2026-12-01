//go:build linux

package wall

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPrepareChildCgroupRejectsDotNames(t *testing.T) {
	for _, bad := range []string{"", ".", "..", "a/b", `a\b`} {
		if cg, err := PrepareChildCgroup(bad); err == nil {
			if cg != nil {
				cg.CloseFD()
			}
			t.Errorf("PrepareChildCgroup(%q) succeeded, want error", bad)
		}
	}
}

func TestChildCgroupFreezeTimeoutRollsBackToThawed(t *testing.T) {
	dir := t.TempDir()
	freezePath := filepath.Join(dir, "cgroup.freeze")
	eventsPath := filepath.Join(dir, "cgroup.events")
	if err := os.WriteFile(freezePath, []byte("0"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Keep cgroup.events reporting "frozen 0" so Freeze times out while waiting
	// for "frozen 1", and rollback's wait for "frozen 0" completes immediately.
	if err := os.WriteFile(eventsPath, []byte("populated 1\nfrozen 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cg := &ChildCgroup{dir: dir}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	err := cg.Freeze(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Freeze = %v, want context.DeadlineExceeded", err)
	}
	got, rerr := os.ReadFile(freezePath)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if strings.TrimSpace(string(got)) != "0" {
		t.Fatalf("cgroup.freeze = %q after timed-out Freeze, want \"0\"", string(got))
	}
}
