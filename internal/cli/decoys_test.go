package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/render"
)

func TestLsSessionExtraDecoyIndicator(t *testing.T) {
	s := client.Session{
		ID:          "abc123",
		Name:        "work",
		State:       api.StateWorking,
		DecoyUsed:   true,
		DecoyDetail: "decoy aws, sent to sts.amazonaws.com",
	}
	plain := lsSessionExtraColored(s, false)
	if plain != "  decoy used" {
		t.Fatalf("plain extra = %q, want %q", plain, "  decoy used")
	}
	colored := lsSessionExtraColored(s, true)
	if !strings.Contains(colored, "\x1b[31mdecoy used\x1b[0m") {
		t.Fatalf("colored extra = %q, want red ANSI decoy used", colored)
	}
}

func TestPolicyLogDecoyEntryFormatsUnderSecretDoor(t *testing.T) {
	e := api.PolicyLogEntry{
		V:       1,
		Time:    "2026-11-30T07:00:00Z",
		Event:   "decoy",
		Session: "abc123",
		Detail:  "decoy aws, sent to sts.amazonaws.com",
	}
	if door := api.PolicyLogEntryDoor(e); door != "secret" {
		t.Fatalf("PolicyLogEntryDoor(decoy) = %q, want secret", door)
	}
	line := render.FormatPolicyLogLine(e, time.UTC)
	if !strings.Contains(line, "decoy aws, sent to sts.amazonaws.com") {
		t.Fatalf("formatted line = %q", line)
	}
}

func TestConfigSettingsAndSetOverrideDecoys(t *testing.T) {
	dir := t.TempDir()
	cfg := `
[sandbox]
decoys = true

[lock.sandbox]
decoys = true

[profiles.quiet.sandbox]
decoys = false
`
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	s, warn := client.NewStore(client.Roots{ConfigDir: dir}).LoadSettingsChecked()
	if warn != "" {
		t.Fatalf("unexpected warning: %s", warn)
	}
	if s.Sandbox.Decoys == nil || !*s.Sandbox.Decoys {
		t.Fatalf("Sandbox.Decoys = %v, want true", s.Sandbox.Decoys)
	}
	if s.Lock.Sandbox.Decoys == nil || !*s.Lock.Sandbox.Decoys {
		t.Fatalf("Lock.Sandbox.Decoys = %v, want true", s.Lock.Sandbox.Decoys)
	}
	if prof := s.Profiles["quiet"]; prof.Sandbox.Decoys == nil || *prof.Sandbox.Decoys {
		t.Fatalf("profile quiet Decoys = %v, want false", prof.Sandbox.Decoys)
	}

	var cliLayer api.Layer
	if err := client.ApplySetOverride(&cliLayer, "sandbox.decoys=false"); err != nil {
		t.Fatalf("ApplySetOverride: %v", err)
	}
	if cliLayer.Sandbox == nil || cliLayer.Sandbox.Decoys == nil || *cliLayer.Sandbox.Decoys {
		t.Fatalf("cliLayer.Sandbox.Decoys = %+v, want false", cliLayer.Sandbox)
	}
}

func TestEventsSecretMisuseSummaryUsesDetailAndReason(t *testing.T) {
	want := "decoy aws, sent to sts.amazonaws.com"
	if got := eventSummary(api.WatchEvent{Event: api.EventSecretMisuse, Detail: want}); got != want {
		t.Fatalf("eventSummary(Detail) = %q, want %q", got, want)
	}
	if got := eventSummary(api.WatchEvent{Event: api.EventSecretMisuse, Reason: want}); got != want {
		t.Fatalf("eventSummary(Reason fallback) = %q, want %q", got, want)
	}
	if got := eventSummary(api.WatchEvent{Event: api.EventSecretMisuse}); got != "secret misuse" {
		t.Fatalf("eventSummary(empty) = %q, want %q", got, "secret misuse")
	}
}
