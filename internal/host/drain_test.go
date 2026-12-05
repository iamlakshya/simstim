package host

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

func outsideSessionForTest(t *testing.T) {
	t.Helper()
	cgroup := fmt.Sprintf("0::/user.slice/user-%d.slice/session-1.scope\n", os.Getuid())
	self, ns := SelfCgroup, CgroupNamespaces
	SelfCgroup = func() ([]byte, error) { return []byte(cgroup), nil }
	CgroupNamespaces = func() (string, string, error) { return "cgroup:[1]", "cgroup:[1]", nil }
	t.Cleanup(func() { SelfCgroup, CgroupNamespaces = self, ns })
}

func TestSetDrainValidationAndLog(t *testing.T) {
	outsideSessionForTest(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(home, "run"))
	if err := os.MkdirAll(filepath.Join(home, "run"), 0o700); err != nil {
		t.Fatal(err)
	}

	var pe *proto.Error
	if _, err := SetDrain(true, "   "); !errors.As(err, &pe) || pe.Code != "bad_value" {
		t.Fatalf("empty drain reason = %v, want bad_value", err)
	}
	if _, err := SetDrain(true, DrainReasonPurge); !errors.As(err, &pe) || pe.Code != "bad_value" {
		t.Fatalf("purge drain reason = %v, want bad_value", err)
	}
	if _, err := SetDrain(true, "line1\nline2"); !errors.As(err, &pe) || pe.Code != "bad_value" {
		t.Fatalf("control-char drain reason = %v, want bad_value", err)
	}
	if _, err := SetDrain(true, strings.Repeat("a", maxDrainReasonRunes+1)); !errors.As(err, &pe) || pe.Code != "bad_value" {
		t.Fatalf("overlong drain reason = %v, want bad_value", err)
	}

	res, err := SetDrain(true, "reboot")
	if err != nil {
		t.Fatalf("SetDrain(on): %v", err)
	}
	if !res.Draining || res.Reason != "reboot" || res.Since == nil || res.Since.IsZero() {
		t.Fatalf("SetDrain(on) = %+v", res)
	}
	cur := CurrentDrain()
	if cur == nil || !cur.Draining || cur.Reason != "reboot" {
		t.Fatalf("CurrentDrain = %+v", cur)
	}

	// Walled New is refused with draining and drain=off hint.
	_, err = New(NewArgs{Wall: api.LevelProcess, Argv: []string{"/bin/sh", "-c", "true"}})
	if !errors.As(err, &pe) || pe.Code != "draining" || !strings.Contains(pe.Hint, "drain=off") {
		t.Fatalf("New(process) while drained = %v, want draining with drain=off hint", err)
	}

	// Undrain removes drain.json and records both transitions in drain.log.
	res, err = SetDrain(false, "")
	if err != nil {
		t.Fatalf("SetDrain(off): %v", err)
	}
	if res.Draining || CurrentDrain() != nil {
		t.Fatalf("after undrain: res=%+v cur=%+v", res, CurrentDrain())
	}
	if err := checkDrain(true); err != nil {
		t.Fatalf("checkDrain(true) after undrain = %v, want nil", err)
	}

	raw, err := os.ReadFile(paths.DrainLog())
	if err != nil {
		t.Fatalf("read drain.log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("drain.log has %d lines, want 2:\n%s", len(lines), raw)
	}
	var first, second DrainLogEntry
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("unmarshal line 0: %v", err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
		t.Fatalf("unmarshal line 1: %v", err)
	}
	if first.Action != "drain" || first.Reason != "reboot" || first.At.IsZero() {
		t.Errorf("line 0 = %+v, want drain/reboot", first)
	}
	if second.Action != "undrain" || second.PreviousReason != "reboot" || second.At.IsZero() {
		t.Errorf("line 1 = %+v, want undrain with previous_reason=reboot", second)
	}
}

func TestSetDrainRefusesModificationDuringPurge(t *testing.T) {
	outsideSessionForTest(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(home, "run"))
	if err := os.MkdirAll(filepath.Join(home, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	unlock, err := lockPlace()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeDrainMark(DrainReasonPurge); err != nil {
		unlock()
		t.Fatal(err)
	}
	unlock()

	var pe *proto.Error
	if _, err := SetDrain(false, ""); !errors.As(err, &pe) || pe.Code != "draining" {
		t.Fatalf("SetDrain(off) during purge = %v, want draining", err)
	}
}

func TestDrainAllowsRestoreAndKeepsRunningSession(t *testing.T) {
	outsideSessionForTest(t)
	// Skip when test binary cannot act as host helper (uses real holder spawn via
	// startSession in hosttest; see TestDrainRestoreUnderHosttest below).
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(home, "run"))
	if err := os.MkdirAll(filepath.Join(home, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := SetDrain(true, "maintenance"); err != nil {
		t.Fatal(err)
	}
	// Restore reads drain-independent manifests; a policy=never manifest is
	// skipped cleanly rather than refused by drain.
	m := &Manifest{
		Schema:    1,
		ID:        "res22222",
		Name:      "rebooted",
		Cwd:       home,
		Agent:     AgentInfo{Kind: "shell", Argv: []string{"/bin/sh", "-c", "sleep 1"}},
		CreatedAt: time.Now().UTC(),
		Run:       Runtime{BootID: "previous-boot"},
		Restart:   Restart{Policy: "never", MaxAttempts: 3},
		Status:    Status{State: StateWorking, Since: time.Now().UTC()},
	}
	if err := paths.EnsurePrivateDir(paths.SessionDir(m.ID)); err != nil {
		t.Fatal(err)
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	results := Restore(false)
	if len(results) != 1 || results[0].ID != m.ID || results[0].Action != "skipped" {
		t.Fatalf("Restore while drained = %+v, want 1 skipped result (no drain refusal)", results)
	}
}
