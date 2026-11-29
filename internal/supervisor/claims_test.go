package supervisor

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
)

func TestParseEventValidationAndCleaning(t *testing.T) {
	t.Run("valid status is cleaned", func(t *testing.T) {
		raw := []byte(`{"type":"status","session":"abcd2345","state":"needs_input","source":"screen:claude.ask","reason":"Allow\u001b[31m\u202e\nnow","full_screen":true}`)
		ev, err := ParseEvent(raw)
		if err != nil {
			t.Fatalf("ParseEvent: %v", err)
		}
		if ev.State != api.StateNeedsInput || ev.Source != "screen:claude.ask" || !ev.FullScreen {
			t.Fatalf("unexpected event: %+v", ev)
		}
		if strings.ContainsAny(ev.Reason, "\x1b\n") || strings.ContainsRune(ev.Reason, '\u202e') {
			t.Fatalf("reason was not cleaned: %q", ev.Reason)
		}
	})

	t.Run("rejects forged end states in status", func(t *testing.T) {
		for _, bad := range []string{"exited", "errored", "lost", "starting", ""} {
			raw := []byte(`{"type":"status","state":"` + bad + `","source":"hook"}`)
			if _, err := ParseEvent(raw); err == nil {
				t.Errorf("ParseEvent accepted status state %q", bad)
			}
		}
		// Status sequence sources (osc7501, osc133) may report live errored
		// state with a cleaned reason, while non-sequence sources may not.
		for _, src := range []string{api.SourceOSC7501, api.SourceOSC133} {
			raw := []byte(`{"type":"status","state":"errored","source":"` + src + `","reason":"bad\u001b[31m\nexit"}`)
			ev, err := ParseEvent(raw)
			if err != nil {
				t.Fatalf("ParseEvent(%s errored): %v", src, err)
			}
			if ev.State != api.StateErrored || ev.Source != src || strings.ContainsAny(ev.Reason, "\x1b\n") {
				t.Fatalf("unexpected %s errored event: %+v", src, ev)
			}
		}
		if _, err := ParseEvent([]byte(`{"type":"status","state":"errored","source":"process"}`)); err == nil {
			t.Error("ParseEvent accepted forged process errored status")
		}
	})

	t.Run("rejects bad source format", func(t *testing.T) {
		for _, bad := range []string{"BAD/SOURCE", "has space", strings.Repeat("a", 65)} {
			raw, _ := json.Marshal(guest.Event{Type: "status", State: api.StateWorking, Source: bad})
			if _, err := ParseEvent(raw); err == nil {
				t.Errorf("ParseEvent accepted source %q", bad)
			}
		}
	})

	t.Run("caps and cleans ports", func(t *testing.T) {
		ports := make([]api.Port, 80)
		for i := range ports {
			ports[i] = api.Port{Port: 3000 + i, Address: "127.0.0.1\x1b[0m", PID: i + 1, Process: "node\napp"}
		}
		ports[0].Port = 0 // invalid port dropped
		raw, _ := json.Marshal(guest.Event{Type: "ports", Ports: ports})
		ev, err := ParseEvent(raw)
		if err != nil {
			t.Fatalf("ParseEvent ports: %v", err)
		}
		if len(ev.Ports) != MaxClaimPorts-1 {
			t.Fatalf("got %d ports, want %d", len(ev.Ports), MaxClaimPorts-1)
		}
		if strings.Contains(ev.Ports[0].Address, "\x1b") || strings.Contains(ev.Ports[0].Process, "\n") {
			t.Fatalf("port fields not cleaned: %+v", ev.Ports[0])
		}
	})

	t.Run("caps payload size and rejects unknown types", func(t *testing.T) {
		if _, err := ParseEvent(nil); err == nil {
			t.Error("accepted empty event")
		}
		big := bytes.Repeat([]byte("a"), MaxCtlEventBytes+1)
		if _, err := ParseEvent(big); err == nil {
			t.Error("accepted oversized event")
		}
		if _, err := ParseEvent([]byte(`{"type":"bogus"}`)); err == nil {
			t.Error("accepted unknown type")
		}
		if _, err := ParseEvent([]byte(`{"type":"alert","kind":"exited"}`)); err == nil {
			t.Error("accepted forged exited alert")
		}
		if _, err := ParseEvent([]byte(`{"type":"alert","kind":"` + alerts.NeedsInput + `","detail":"ok"}`)); err != nil {
			t.Errorf("rejected valid alert: %v", err)
		}
		if _, err := ParseEvent([]byte(`{"type":"setup","exit_code":0,"detail":"/work/app/setup","reason":"setup"}`)); err != nil {
			t.Errorf("rejected valid setup event: %v", err)
		}
		if _, err := ParseEvent([]byte(`{"type":"setup","exit_code":999,"detail":"/work/app/setup","reason":"setup"}`)); err == nil {
			t.Error("accepted out-of-range setup exit code")
		}
		if _, err := ParseEvent([]byte(`{"type":"setup_skipped","detail":"/work/app/setup","reason":"changed"}`)); err != nil {
			t.Errorf("rejected valid setup_skipped event: %v", err)
		}
		if _, err := ParseEvent([]byte(`{"type":"setup_output","lines":[]}`)); err == nil {
			t.Error("accepted empty setup_output event")
		}
		evOut, err := ParseEvent([]byte(`{"type":"setup_output","lines":["installing\u001b[31m\nnow","ok"]}`))
		if err != nil || len(evOut.Lines) != 2 {
			t.Fatalf("setup_output ParseEvent = (%+v, %v), want 2 cleaned lines", evOut, err)
		}
		if strings.ContainsAny(evOut.Lines[0], "\x1b\n") {
			t.Errorf("setup_output line was not cleaned: %q", evOut.Lines[0])
		}
	})
}

func TestEventLimiter(t *testing.T) {
	lim := newEventLimiter(MaxCtlEventsPerSec)
	now := time.Now()
	lim.last = now
	for i := range MaxCtlEventsPerSec {
		if !lim.Allow(now) {
			t.Fatalf("burst event %d was rejected", i)
		}
	}
	if lim.Allow(now) {
		t.Fatal("event beyond burst was allowed")
	}
	if !lim.Allow(now.Add(100 * time.Millisecond)) {
		t.Fatal("event after refill was rejected")
	}
}

func FuzzParseCtlEvent(f *testing.F) {
	seeds := []string{
		`{"type":"heartbeat"}`,
		`{"type":"status","session":"abcd2345","state":"working","source":"output","reason":"ok"}`,
		`{"type":"status","session":"abcd2345","state":"needs_input","source":"notify","reason":"hello\u001b[31m\u202eworld"}`,
		`{"type":"status","state":"exited","source":"hook"}`,
		`{"type":"alert","session":"abcd2345","kind":"needs_input","detail":"Proceed?"}`,
		`{"type":"agent_id","session":"abcd2345","id":"3f2b8c1e-9d4a-4e6b-8f7c-1a2b3c4d5e6f","id_source":"clear"}`,
		`{"type":"ended","session":"abcd2345","exit_code":0,"signal":""}`,
		`{"type":"setup","session":"abcd2345","exit_code":7,"detail":"/work/app/setup","reason":"setup"}`,
		`{"type":"setup_skipped","session":"abcd2345","detail":"/work/app/setup","reason":"changed after start"}`,
		`{"type":"setup_output","session":"abcd2345","lines":["npm ci\u001b[31m","done"]}`,
		`{"type":"ports","ports":[{"port":8080,"address":"127.0.0.1","pid":12,"process":"srv"}]}`,
		`{"type":"resize","cols":120,"rows":40}`,
		`not json`,
		`{}`,
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		ev, err := ParseEvent(data)
		if err != nil {
			return
		}
		if utf8.RuneCountInString(ev.Reason) > maxReasonRunes {
			t.Fatalf("reason exceeds %d runes: %d", maxReasonRunes, utf8.RuneCountInString(ev.Reason))
		}
		if utf8.RuneCountInString(ev.Detail) > maxDetailRunes {
			t.Fatalf("detail exceeds %d runes: %d", maxDetailRunes, utf8.RuneCountInString(ev.Detail))
		}
		for _, r := range ev.Reason + ev.Detail + ev.Signal + ev.Session {
			if api.Unclean(r) {
				t.Fatalf("unclean rune %U remained after ParseEvent", r)
			}
		}
		if len(ev.Lines) > maxSetupEventLines {
			t.Fatalf("too many setup lines: %d", len(ev.Lines))
		}
		for _, line := range ev.Lines {
			if utf8.RuneCountInString(line) > maxDetailRunes {
				t.Fatalf("setup line exceeds %d runes: %d", maxDetailRunes, utf8.RuneCountInString(line))
			}
			for _, r := range line {
				if api.Unclean(r) {
					t.Fatalf("unclean rune %U remained in setup line after ParseEvent", r)
				}
			}
		}
		if len(ev.Ports) > MaxClaimPorts {
			t.Fatalf("too many ports: %d", len(ev.Ports))
		}
		if ev.Type == "status" {
			validLiveErr := ev.State == api.StateErrored && api.IsStatusSequenceSource(ev.Source)
			if ev.State != api.StateWorking && ev.State != api.StateIdle && ev.State != api.StateNeedsInput && !validLiveErr {
				t.Fatalf("unexpected status state %q (source %q)", ev.State, ev.Source)
			}
			if !sourcePattern.MatchString(ev.Source) {
				t.Fatalf("unexpected status source %q", ev.Source)
			}
		}
	})
}

func TestSupervisorHandleHoldStateIgnoresStaleRevision(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("XDG_DATA_HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", tmp)

	now := time.Now().UTC()
	m := &host.Manifest{
		Schema:    1,
		ID:        "rev23456",
		Name:      "rev-test",
		CreatedAt: now,
		Status:    host.Status{State: host.StateWorking, Since: now, Source: "start"},
	}
	if err := m.Save(); err != nil {
		t.Fatalf("save manifest: %v", err)
	}
	s := &Supervisor{
		id: m.ID,
		m:  m,
	}

	// Rev 2 opens a hold -> status becomes needs_input (source=network).
	s.handleHoldState(egress.HoldStateEvent{
		Kind:     "hold_state",
		Revision: 2,
		Opened:   true,
		Held:     []api.HeldRequest{{ID: "h1", Host: "a.example", Port: 443, Waiting: 1}},
	})
	if len(s.m.Held) != 1 || s.m.Status.State != host.StateNeedsInput || s.m.Status.Source != api.NetworkSource {
		t.Fatalf("after rev 2: held=%v status=%+v", s.m.Held, s.m.Status)
	}

	// Rev 3 clears the hold -> status restores to working.
	s.handleHoldState(egress.HoldStateEvent{
		Kind:     "hold_state",
		Revision: 3,
		Held:     nil,
	})
	if len(s.m.Held) != 0 || s.m.Status.Source == api.NetworkSource {
		t.Fatalf("after rev 3: held=%v status=%+v", s.m.Held, s.m.Status)
	}

	// Stale rev 2 arriving late must be ignored and must NOT revert status.
	s.handleHoldState(egress.HoldStateEvent{
		Kind:     "hold_state",
		Revision: 2,
		Opened:   true,
		Held:     []api.HeldRequest{{ID: "h1", Host: "a.example", Port: 443, Waiting: 1}},
	})
	if len(s.held) != 0 || len(s.m.Held) != 0 || s.m.Status.State == host.StateNeedsInput || s.m.Status.Source == api.NetworkSource {
		t.Fatalf("stale rev 2 reverted cleared hold state: held=%v manifest.Held=%v status=%+v", s.held, s.m.Held, s.m.Status)
	}
}

func TestStartErrorReasonKeepsTheHint(t *testing.T) {
	long := "read host helper for microvm tools image: open /" + strings.Repeat("deep/", 150) + "helper: no such file or directory. Try: reinstall the host helper with host upgrade"
	got := startErrorReason(long)
	if n := utf8.RuneCountInString(got); n > maxDetailRunes {
		t.Fatalf("reason has %d runes, want at most %d", n, maxDetailRunes)
	}
	if !strings.HasSuffix(got, "Try: reinstall the host helper with host upgrade") {
		t.Fatalf("reason lost its hint: %q", got)
	}
	if !strings.HasPrefix(got, "read host helper") {
		t.Fatalf("reason lost its start: %q", got)
	}
	if short := "x failed. Try: y"; startErrorReason(short) != short {
		t.Fatalf("short reason changed: %q", startErrorReason(short))
	}
	if noHint := strings.Repeat("z", 900); utf8.RuneCountInString(startErrorReason(noHint)) != maxDetailRunes {
		t.Fatal("a long reason with no hint is not cut to the limit")
	}
}
