package host_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/paths"
)

func TestDrainBridgeKeepsRunningAllowsRestoreAndLogs(t *testing.T) {
	h := hosttest.New(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Start a live session before draining; it must stay running while drained.
	running, err := host.New(host.NewArgs{Name: "keep-alive", Cwd: h.Home, Argv: []string{"/bin/sh", "-c", "sleep 60"}})
	if err != nil {
		t.Fatalf("start pre-drain session: %v", err)
	}
	t.Cleanup(func() { _, _ = host.Delete(running.ID) })

	// Connect over a real hosttest bridge and turn drain on.
	ch, _ := h.ClientHost("box")
	conn, err := client.Dial(ctx, ch, false)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	if !conn.HasFeature(api.FeatureDrain) {
		t.Fatal("bridge hello missing drain feature")
	}
	res, err := conn.Drain(ctx, true, "reboot")
	if err != nil {
		t.Fatalf("conn.Drain(on): %v", err)
	}
	if !res.Draining || res.Reason != "reboot" {
		t.Fatalf("conn.Drain(on) = %+v", res)
	}

	// Doctor over the bridge reports the drain mark and drain health item.
	doc, err := conn.Doctor(ctx)
	if err != nil {
		t.Fatalf("conn.Doctor: %v", err)
	}
	if doc.Drain == nil || !doc.Drain.Draining || doc.Drain.Reason != "reboot" {
		t.Fatalf("Doctor.Drain = %+v", doc.Drain)
	}
	hasDrainHealth := false
	for _, it := range doc.Health {
		if it.ID == "drain" && it.Severity == api.HealthBlocksNew {
			hasDrainHealth = true
		}
	}
	if !hasDrainHealth {
		t.Fatalf("Doctor.Health missing drain blocks_new: %+v", doc.Health)
	}

	// New walled sandbox is refused with draining and enriched host hint.
	_, err = conn.NewSession(ctx, client.NewArgs{
		Name: "blocked", Cwd: h.Home, Wall: api.LevelProcess, Argv: []string{"/bin/sh", "-c", "sleep 60"},
	})
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "draining" || !strings.Contains(ue.Msg, "box is draining (reboot)") || !strings.Contains(ue.Hint, "host set box drain=off") {
		t.Fatalf("NewSession while drained = %v, want draining enriched with host name", err)
	}

	// Pre-existing session is still alive.
	sessions, err := conn.Sessions(ctx)
	if err != nil {
		t.Fatalf("Sessions: %v", err)
	}
	foundRunning := false
	for _, s := range sessions {
		if s.ID == running.ID && s.Alive {
			foundRunning = true
		}
	}
	if !foundRunning {
		t.Fatalf("pre-drain session %s did not stay alive: %+v", running.ID, sessions)
	}

	// host.Restore skips the drain check so a drained host can restore after reboot.
	rebooted := &host.Manifest{
		Schema:    1,
		ID:        "reb22222",
		Name:      "after-reboot",
		Cwd:       h.Home,
		Agent:     host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh", "-c", "sleep 60"}, Command: []string{"/bin/sh", "-c", "sleep 60"}},
		CreatedAt: time.Now().UTC(),
		Run:       host.Runtime{BootID: "prior-boot"},
		Restart:   host.Restart{Policy: "resume", MaxAttempts: 3},
		Status:    host.Status{State: host.StateWorking, Since: time.Now().UTC()},
	}
	if err := paths.EnsurePrivateDir(paths.SessionDir(rebooted.ID)); err != nil {
		t.Fatal(err)
	}
	if err := rebooted.Save(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = host.Delete(rebooted.ID) })

	restored := host.Restore(false)
	gotRestored := false
	for _, r := range restored {
		if r.ID == rebooted.ID && r.Action == "restored" {
			gotRestored = true
		}
	}
	if !gotRestored {
		t.Fatalf("host.Restore while drained did not restore %s: %+v", rebooted.ID, restored)
	}

	// Undrain over the bridge clears drain.json and logs both changes.
	res, err = conn.Drain(ctx, false, "")
	if err != nil {
		t.Fatalf("conn.Drain(off): %v", err)
	}
	if res.Draining {
		t.Fatalf("conn.Drain(off) = %+v", res)
	}
	doc, err = conn.Doctor(ctx)
	if err != nil {
		t.Fatalf("Doctor after undrain: %v", err)
	}
	if doc.Drain != nil {
		t.Fatalf("Doctor.Drain after undrain = %+v, want nil", doc.Drain)
	}
	rawLog, err := os.ReadFile(paths.DrainLog())
	if err != nil {
		t.Fatalf("read drain.log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawLog)), "\n")
	if len(lines) < 2 {
		t.Fatalf("drain.log lines = %d, want >= 2:\n%s", len(lines), rawLog)
	}
	var e1, e2 host.DrainLogEntry
	if err := json.Unmarshal([]byte(lines[0]), &e1); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &e2); err != nil {
		t.Fatal(err)
	}
	if e1.Action != "drain" || e1.Reason != "reboot" || e2.Action != "undrain" || e2.PreviousReason != "reboot" {
		t.Fatalf("drain.log entries = %+v, %+v", e1, e2)
	}
}
