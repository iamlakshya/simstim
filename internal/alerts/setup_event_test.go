package alerts

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestSetupAlertEventsMetadataAndNonEnding(t *testing.T) {
	for _, kind := range []string{SetupDone, SetupFailed} {
		if !slices.Contains(Kinds(), kind) {
			t.Errorf("%s missing from Kinds", kind)
		}
		if !slices.Contains(DefaultEvents(), kind) {
			t.Errorf("%s missing from DefaultEvents", kind)
		}
		if ntfyTagFor(kind) == "" {
			t.Errorf("%s missing ntfy tag", kind)
		}
	}

	code0 := 0
	doneEv := Event{
		Event:    SetupDone,
		Host:     "box",
		Session:  Session{ID: "abcd1234", Name: "app", Agent: "claude", Dir: "/work/app"},
		ExitCode: &code0,
	}
	if doneEv.ends() {
		t.Fatal("setup_done must not be treated as a session-ending event")
	}
	if got := summary(doneEv); !strings.Contains(got, "finished setup") {
		t.Errorf("setup_done summary = %q, want finished setup", got)
	}

	code7 := 7
	failEv := Event{
		Event:    SetupFailed,
		Host:     "box",
		Session:  Session{ID: "abcd1234", Name: "app", Agent: "claude", Dir: "/work/app"},
		ExitCode: &code7,
	}
	if failEv.ends() {
		t.Fatal("setup_failed carries a script exit code and must not be treated as session end")
	}
	if got := summary(failEv); !strings.Contains(got, "setup failed (exit 7)") {
		t.Errorf("setup_failed summary = %q, want setup failed (exit 7)", got)
	}

	n := &ntfySink{}
	if got := n.priority(SetupFailed); got != "high" {
		t.Errorf("ntfy priority(setup_failed) = %q, want high", got)
	}
	if got := n.priority(SetupDone); got != "default" {
		t.Errorf("ntfy priority(setup_done) = %q, want default", got)
	}

	var parsed otlpLogsRequest
	if err := json.Unmarshal(failEv.OTLPJSON(), &parsed); err != nil {
		t.Fatalf("OTLPJSON(setup_failed): %v", err)
	}
	rec := parsed.ResourceLogs[0].ScopeLogs[0].LogRecords[0]
	if rec.SeverityText != "ERROR" || rec.SeverityNumber != 17 {
		t.Errorf("OTLP severity(setup_failed) = (%d, %q), want (17, ERROR)", rec.SeverityNumber, rec.SeverityText)
	}
}
