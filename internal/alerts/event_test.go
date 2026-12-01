package alerts

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestSummary(t *testing.T) {
	code, zero := 2, 0
	s := Session{ID: "abc", Name: "api-tests"}
	cases := []struct {
		ev   Event
		want string
	}{
		{Event{Event: NeedsInput, Session: Session{ID: "abc", Name: "auth-fix"}}, "auth-fix on box needs you"},
		{Event{Event: Failed, Session: s, ExitCode: &code}, "api-tests on box failed (exit 2)"},
		{Event{Event: Failed, Session: s, ExitCode: &code, Signal: "killed"}, "api-tests on box failed (signal: killed)"},
		{Event{Event: Exited, Session: s, ExitCode: &zero}, "api-tests on box ended"},
		{Event{Event: TurnDone, Session: s, Turn: 4*time.Minute + 12*time.Second}, "api-tests on box finished a turn (4m12s)"},
		{Event{Event: TurnDone, Session: s, Turn: 2 * time.Hour}, "api-tests on box finished a turn (2h)"},
		{Event{Event: OOM, Session: s}, "api-tests on box ran out of memory, and a process was stopped"},
		{Event{Event: Started, Session: s}, "api-tests started on box"},
		{Event{Event: Restored, Session: s}, "api-tests was restored on box after a restart"},
		{Event{Event: Test}, "Test alert from box"},
		{Event{Event: NeedsInput, Session: Session{ID: "abc"}}, "abc on box needs you"},
		{Event{Event: Memory, Session: s, Usage: "2.7 of 2.9 GiB"}, "api-tests on box is close to its memory cap (2.7 of 2.9 GiB)"},
		{Event{Event: Memory, Session: s}, "api-tests on box is close to its memory cap"},
		{Event{Event: ModelBudget, Session: s, Usage: "2000412 of 2000000 tokens"}, "api-tests on box reached its model token budget (2000412 of 2000000 tokens)"},
		{Event{Event: ModelBudget, Session: s}, "api-tests on box reached its model token budget"},
		{Event{Event: WallDowngraded, Session: s, Usage: "none, below process"}, "api-tests on box started below its wall floor (none, below process)"},
		{Event{Event: WallDowngraded, Session: s}, "api-tests on box started below its wall floor"},
		{Event{Event: SecretMinted, Session: s}, "api-tests on box received a newly minted credential (replaced with a sentinel)"},
		{Event{Event: SecretExposed, Session: s, Usage: "OPENAI_API_KEY"}, "api-tests on box started with exposed secrets (OPENAI_API_KEY)"},
		{Event{Event: SecretExposed, Session: s}, "api-tests on box started with exposed secrets"},
	}
	for _, c := range cases {
		c.ev.Host = "box"
		if got := summary(c.ev); got != c.want {
			t.Errorf("summary(%s) = %q, want %q", c.ev.Event, got, c.want)
		}
	}
}

func TestEventJSON(t *testing.T) {
	ev := prepare(Event{Event: NeedsInput, Session: Session{ID: "abc", Name: "n", Agent: "claude", Dir: "/d"},
		Detail: "secret code", at: time.Date(2026, 10, 15, 10, 0, 0, 123, time.UTC)}, "box", &Settings{})
	var m map[string]any
	if err := json.Unmarshal(ev.JSON(), &m); err != nil {
		t.Fatal(err)
	}
	if m["v"] != 1.0 || m["event"] != "needs_input" || m["host"] != "box" || m["time"] != "2026-10-15T10:00:00Z" || m["summary"] != "n on box needs you" {
		t.Errorf("json = %v", m)
	}
	for _, k := range []string{"exit_code", "signal", "detail", "Turn"} {
		if _, ok := m[k]; ok {
			t.Errorf("json has %s: %v", k, m)
		}
	}
	sess, _ := m["session"].(map[string]any)
	if sess["id"] != "abc" || sess["name"] != "n" || sess["agent"] != "claude" || sess["dir"] != "/d" {
		t.Errorf("session = %v", sess)
	}
}

func TestEventEnv(t *testing.T) {
	code := 3
	ev := Event{V: 1, Event: Failed, Host: "box", Session: Session{ID: "abc", Name: "a\x00b"}, ExitCode: &code, Summary: "s"}
	env := strings.Join(ev.env(), "\n")
	for _, want := range []string{brand.Env("EVENT") + "=failed", brand.Env("SESSION_NAME") + "=ab", brand.Env("EXIT_CODE") + "=3", brand.Env("HOST") + "=box"} {
		if !strings.Contains(env, want) {
			t.Errorf("env lacks %q:\n%s", want, env)
		}
	}
}

// An unwalled event carries no detail_from field or <NAME>_DETAIL_FROM variable;
// a walled event marks its guest-originated detail with detail_from="guest"
// (docs/contributing/isolation-spec.md 10.8).
func TestEventDetailFrom(t *testing.T) {
	ev := Event{V: 1, Event: NeedsInput, Host: "box", Detail: "Proceed?", Summary: "s"}
	if j := string(ev.JSON()); strings.Contains(j, "detail_from") {
		t.Errorf("unwalled JSON has detail_from: %s", j)
	}
	if env := strings.Join(ev.env(), "\n"); strings.Contains(env, "DETAIL_FROM") {
		t.Errorf("unwalled env has DETAIL_FROM:\n%s", env)
	}

	walled := Event{V: 1, Event: NeedsInput, Host: "box", Detail: "Proceed?", DetailFrom: "guest", Summary: "s"}
	if j := string(walled.JSON()); !strings.Contains(j, `"detail_from":"guest"`) {
		t.Errorf("walled JSON lacks detail_from=guest: %s", j)
	}
	if env := strings.Join(walled.env(), "\n"); !strings.Contains(env, brand.Env("DETAIL_FROM")+"=guest") {
		t.Errorf("walled env lacks DETAIL_FROM=guest:\n%s", env)
	}
}

func TestAlertEventMatchesSchema(t *testing.T) {
	if Version != schema.Version {
		t.Fatalf("alerts.Version = %d, want schema.Version = %d", Version, schema.Version)
	}
	// Keep alerts.Event / alerts.Session JSON fields in lockstep with
	// schema.AlertEvent / schema.AlertEventSession so drift fails immediately.
	if got, want := jsonFieldNames(reflect.TypeFor[Event]()), jsonFieldNames(reflect.TypeFor[schema.AlertEvent]()); !slices.Equal(got, want) {
		t.Errorf("Event JSON fields = %v, schema.AlertEvent fields = %v", got, want)
	}
	if got, want := jsonFieldNames(reflect.TypeFor[Session]()), jsonFieldNames(reflect.TypeFor[schema.AlertEventSession]()); !slices.Equal(got, want) {
		t.Errorf("Session JSON fields = %v, schema.AlertEventSession fields = %v", got, want)
	}

	at := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	allKinds := append([]string{Test}, Kinds()...)
	for _, kind := range allKinds {
		for _, withDetail := range []bool{false, true} {
			ev, err := TestEvent(kind, "/work/repo")
			if err != nil {
				t.Fatalf("TestEvent(%q): %v", kind, err)
			}
			ev.at = at
			if kind == NeedsInput && withDetail {
				ev.DetailFrom = "guest"
			}
			if kind == Failed {
				ev.Signal = "killed"
			}
			ev = prepare(ev, "my-vps", &Settings{Detail: withDetail})
			raw := ev.JSON()
			if err := schema.Validate("alert_event", raw); err != nil {
				t.Errorf("%s (detail=%v) failed alert_event validation: %v\n%s", kind, withDetail, err, raw)
			}
		}
	}

	// JSON webhook delivery sends a payload matching alert_event.
	var webhookBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webhookBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	ws := &webhookSink{d: api.AlertDestination{Type: "webhook", URL: srv.URL, Format: "json"}, client: srv.Client()}
	code := 2
	ev := prepare(Event{
		Event: Failed, Session: Session{ID: "q3k7mz2a", Name: "api-tests", Agent: "codex", Dir: "/work"},
		ExitCode: &code, Detail: "Proceed?", DetailFrom: "guest", Reason: "stop", at: at,
	}, "my-vps", &Settings{Detail: true})
	if _, err := ws.send(context.Background(), ev); err != nil {
		t.Fatalf("webhookSink.send: %v", err)
	}
	if err := schema.Validate("alert_event", webhookBody); err != nil {
		t.Errorf("webhook JSON body failed alert_event validation: %v\n%s", err, webhookBody)
	}

	// Command delivery writes one JSON line on stdin matching alert_event.
	cs := &commandSink{run: "cat", dir: t.TempDir()}
	out, err := cs.send(context.Background(), ev)
	if err != nil {
		t.Fatalf("commandSink.send: %v", err)
	}
	if err := schema.Validate("alert_event", []byte(out)); err != nil {
		t.Errorf("command stdin failed alert_event validation: %v\n%s", err, out)
	}
}

func TestWallDowngradedMetadataMatchesSecurityEvents(t *testing.T) {
	srv, reqs := server(t)
	s := newSink(api.AlertDestination{Type: "ntfy", URL: srv.URL + "/t"}, sinkEnv{client: NewHTTPClient()})
	if _, err := s.send(context.Background(), testEvent(WallDowngraded)); err != nil {
		t.Fatal(err)
	}
	hdr := reqs()[0].header
	if hdr.Get("Tags") == "" {
		t.Errorf("WallDowngraded ntfy Tags header is empty")
	}
	if hdr.Get("Priority") != "high" {
		t.Errorf("WallDowngraded ntfy Priority = %q, want high", hdr.Get("Priority"))
	}
	sevNum, sevText := otlpSeverity(WallDowngraded)
	if sevNum != 13 || sevText != "WARN" {
		t.Errorf("otlpSeverity(WallDowngraded) = (%d, %q), want (13, WARN)", sevNum, sevText)
	}
	// Every configurable kind must have complete metadata, and Kinds()/DefaultEvents() return clones.
	ks := Kinds()
	for _, k := range ks {
		if ntfyTagFor(k) == "" {
			t.Errorf("event %q has empty ntfy tag", k)
		}
	}
	ks[0] = "mutated"
	if Kinds()[0] == "mutated" {
		t.Fatal("mutating Kinds() return slice corrupted package state")
	}
	defs := DefaultEvents()
	defs[0] = "mutated"
	if DefaultEvents()[0] == "mutated" {
		t.Fatal("mutating DefaultEvents() return slice corrupted package state")
	}
}

func TestAlertEventCatalogueInSyncWithAPI(t *testing.T) {
	got := api.AlertEventNames()
	want := Kinds()
	if !slices.Equal(got, want) {
		t.Fatalf("api.AlertEventNames() = %v, want alerts.Kinds() = %v", got, want)
	}
	kinds := api.AlertEventKinds()
	seen := make(map[string]bool, len(kinds))
	for _, k := range kinds {
		if k.Name == "" || k.Summary == "" {
			t.Errorf("incomplete alert event catalogue entry: %+v", k)
		}
		if seen[k.Name] {
			t.Errorf("duplicate alert event catalogue entry %q", k.Name)
		}
		seen[k.Name] = true
	}
	kinds[0].Name = "mutated"
	if api.AlertEventKinds()[0].Name == "mutated" {
		t.Fatal("mutating api.AlertEventKinds() corrupted package state")
	}
}

func jsonFieldNames(t reflect.Type) []string {
	var names []string
	for f := range t.Fields() {
		if !f.IsExported() {
			continue
		}
		tag := f.Tag.Get("json")
		if tag == "" || tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}
