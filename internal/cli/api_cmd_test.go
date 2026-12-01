package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestAPISchemaCommand(t *testing.T) {
	// Plain table lists every registered schema.
	out, errOut, err := runApart(t, "api", "schema")
	if err != nil || errOut != "" {
		t.Fatalf("api schema: %v\nstderr: %q", err, errOut)
	}
	for _, name := range schema.Names() {
		if !strings.Contains(out, name) {
			t.Errorf("api schema table missing %q", name)
		}
	}

	// --json prints the versioned catalogue and validates against schema_list.
	catOut := okJSON(t, "api", "schema", "--json")
	checkJSON(t, "api schema --json", catOut, false)
	if err := schema.Validate("schema_list", []byte(catOut)); err != nil {
		t.Errorf("api schema --json failed schema validation: %v", err)
	}

	// Single schema prints a Draft 2020-12 JSON Schema document, including
	// versioned exec contracts (provider_job and alert_event).
	for _, name := range []string{"session", "provider_job", "alert_event"} {
		sessOut, errOut, err := runApart(t, "api", "schema", name)
		if err != nil || errOut != "" {
			t.Fatalf("api schema %s: %v\nstderr: %q", name, err, errOut)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(sessOut), &doc); err != nil {
			t.Fatalf("decode %s schema: %v", name, err)
		}
		if doc["$schema"] != schema.Draft202012 {
			t.Errorf("%s $schema = %v, want %s", name, doc["$schema"], schema.Draft202012)
		}
		wantID := schema.SchemaID(name, schema.Version)
		if doc["$id"] != wantID {
			t.Errorf("%s $id = %v, want %s", name, doc["$id"], wantID)
		}
	}

	// --all --json prints every schema keyed by name.
	allOut := okJSON(t, "api", "schema", "--all", "--json")
	var bundle struct {
		V       int                       `json:"v"`
		Schemas map[string]map[string]any `json:"schemas"`
	}
	if err := json.Unmarshal([]byte(allOut), &bundle); err != nil {
		t.Fatalf("decode --all bundle: %v", err)
	}
	if bundle.V != schema.Version || len(bundle.Schemas) != len(schema.Names()) {
		t.Errorf("bundle v=%d count=%d, want %d schemas", bundle.V, len(bundle.Schemas), len(schema.Names()))
	}

	// Unknown schema exits 3 with suggestion and Try: line.
	errText, code := lineErr(t, "api", "schema", "sesson")
	if code != 3 || !strings.Contains(errText, `Did you mean "session"?`) || !strings.Contains(errText, "Try: "+brand.Name+" api schema session") {
		t.Errorf("unknown schema: exit %d\n%s", code, errText)
	}

	// --all with a schema name is a usage error (exit 2).
	errText, code = lineErr(t, "api", "schema", "session", "--all")
	if code != 2 || !strings.Contains(errText, "--all cannot be used with a schema name") {
		t.Errorf("--all with name: exit %d\n%s", code, errText)
	}
}

func TestCLIJSONOutputsValidateAgainstSchemas(t *testing.T) {
	th := newTestHost(t)
	th.h.Install(client.HelperVersion(), "")
	newSession(t, "web", "/bin/sh")
	newSession(t, "ren", "sleep", "60")
	newSession(t, "del", "sleep", "60")
	dbgID := newSession(t, "dbg", "/bin/sh", "-c", "exec sleep 60")
	_ = dbgID
	ended := newSession(t, "done", "/bin/sh", "-c", "exit 0")
	agentEnded(t, ended)
	bundleDir := t.TempDir()
	t.Chdir(bundleDir)
	// Seed a config policy rule so `policy rm ... --dry-run` finds a matching rule.
	if _, _, err := client.AddConfigPolicyDoorRule(context.Background(), "all", "", "allow", api.DefaultPolicyDoor, "api.example.com"); err != nil {
		t.Fatalf("seed policy rule: %v", err)
	}

	cases := []struct {
		schemaName string
		args       []string
	}{
		{"session", []string{"new", "box", "--detach", "--json", "--wall", "none", "--downgrade", "--name", "s1", "--", "sleep", "60"}},
		{"session", []string{"show", "box/web", "--json"}},
		{"session", []string{"show", "box/web", "--screen", "--json"}},
		{"session", []string{"stop", "box/s1", "--json"}},
		{"session", []string{"wait", "box/web", "--until", "running", "--json"}},
		{"session", []string{"send", "box/web", "hello", "--no-enter", "--json"}},
		{"session", []string{"resume", "box/done", "--detach", "--json"}},
		{"host_sessions", []string{"ls", "--json"}},
		{"prune_host", []string{"prune", "box", "--dry-run", "--json"}},
		{"event", []string{"events", "box", "--json"}},
		{"session_log", []string{"logs", "box/web", "--json"}},
		{"ports", []string{"ports", "box/web", "--json"}},
		{"rename", []string{"rename", "box/ren", "ren2", "--json"}},
		{"rm", []string{"rm", "box/del", "-y", "--json"}},
		{"debug_start", []string{"debug", "start", "box/dbg", "--for", "10m", "--only", "memory,runtime", "--json"}},
		{"debug_save", []string{"debug", "save", "box/dbg", "--json"}},
		{"debug_profile", []string{"debug", "profile", "box/dbg", "heap", "--json"}},
		{"debug_bundle", []string{"debug", "bundle", "box/dbg", "--json"}},
		{"debug_stop", []string{"debug", "stop", "box/dbg", "--json"}},
		{"policy_snapshot", []string{"policy", "ls", "--all", "--json"}},
		{"policy_decision", []string{"policy", "check", "pastebin.com", "--all", "--json"}},
		{"policy_rule", []string{"policy", "allow", "api.example.com", "--all", "--dry-run", "--json"}},
		{"policy_remove", []string{"policy", "rm", "api.example.com", "--all", "--dry-run", "--json"}},
		{"policy_apply", []string{"policy", "apply", "--dry-run", "--json"}},
		{"doctor", []string{"doctor", "--json"}},
		{"host", []string{"host", "ls", "--json"}},
		{"host_default", []string{"host", "default", "--json"}},
		{"host_show", []string{"host", "show", "box", "--json"}},
		{"host_set", []string{"host", "set", "box", "label.env=test", "--json"}},
		{"host_test", []string{"host", "test", "box", "--json"}},
		{"host_doctor", []string{"host", "doctor", "box", "--json"}},
		{"host_restore", []string{"host", "restore", "box", "--json"}},
		{"host_start", []string{"host", "start", "box", "--json"}},
		{"host_stop", []string{"host", "stop", "box", "--json"}},
		{"host_status", []string{"host", "status", "box", "--json"}},
		{"host_alerts_set", []string{"host", "alerts", "set", "box", "--command", "true", "--events", "failed", "--json"}},
		{"host_alerts_test", []string{"host", "alerts", "test", "box", "--json"}},
		{"host_alerts", []string{"host", "alerts", "box", "--json"}},
		{"alert_log", []string{"host", "alerts", "log", "box", "--json"}},
		{"host_alerts_off", []string{"host", "alerts", "off", "box", "--json"}},
		{"agent", []string{"agents", "ls", "--json"}},
		{"keymap", []string{"config", "keymap", "--json"}},
		{"config_path", []string{"config", "path", "--json"}},
		{"config_check", []string{"config", "check", "--json"}},
		{"version", []string{"version", "--json"}},
		{"schema_list", []string{"api", "schema", "--json"}},
	}
	for _, tc := range cases {
		out, errOut, err := runApart(t, tc.args...)
		if err != nil {
			t.Errorf("%v: %v\n%s", tc.args, err, errOut)
			continue
		}
		if err := schema.ValidateCLIOutput(tc.schemaName, []byte(out)); err != nil {
			t.Errorf("%v failed validation against %q: %v\n%s", tc.args, tc.schemaName, err, out)
		}
		for _, line := range strings.Split(strings.TrimSpace(errOut), "\n") {
			if line == "" {
				continue
			}
			if err := schema.Validate("warning", []byte(line)); err != nil {
				t.Errorf("%v stderr warning failed validation: %v\n%s", tc.args, err, line)
			}
		}
	}

	// Failing commands with --json emit valid error lines on stderr.
	_, errOut, code := mainRun(t, "host", "test", "nowhere", "--json")
	if code != 3 {
		t.Fatalf("expected exit 3, got %d (%q)", code, errOut)
	}
	if err := schema.Validate("error", []byte(errOut)); err != nil {
		t.Errorf("error line failed validation: %v\n%s", err, errOut)
	}

	// Host removal validates against host_rm (run last because it forgets box).
	rmOut, rmErr, err := runApart(t, "host", "rm", "box", "--json")
	if err != nil || rmErr != "" {
		t.Fatalf("host rm box --json: %v\n%s", err, rmErr)
	}
	if err := schema.ValidateCLIOutput("host_rm", []byte(rmOut)); err != nil {
		t.Errorf("host rm --json failed validation against host_rm: %v\n%s", err, rmOut)
	}

	// Validate host_add, host_create and host_rekey CLI outputs against their
	// registered schemas in dedicated isolated subtests.
	validateHostAddCreateRekeySchemas(t)
}

func TestPolicySnapshotLANAndHostDoctorFixesContracts(t *testing.T) {
	newTestHost(t)

	// policy ls --json preserves both lan=false and lan=true and validates.
	for _, tc := range []struct {
		toml string
		want bool
	}{
		{"[network]\nlan = false\n", false},
		{"[network]\nlan = true\n", true},
	} {
		writeConfigFiles(t, tc.toml, "")
		out := okJSON(t, "policy", "ls", "--all", "--json")
		if err := schema.Validate("policy_snapshot", []byte(out)); err != nil {
			t.Fatalf("policy ls (%s) failed schema validation: %v\n%s", tc.toml, err, out)
		}
		var snap struct {
			LAN *bool `json:"lan"`
		}
		if err := json.Unmarshal([]byte(out), &snap); err != nil {
			t.Fatalf("decode policy ls: %v", err)
		}
		if snap.LAN == nil || *snap.LAN != tc.want {
			t.Errorf("policy ls (%s) lan = %v, want %v\n%s", tc.toml, snap.LAN, tc.want, out)
		}
	}

	// Plain host doctor --json omits "fixes"; host doctor --fix -y --json
	// always includes "fixes" (including empty `[]` when zero fixes apply) and
	// validates against host_doctor.
	plainDoc := okJSON(t, "host", "doctor", "box", "--json")
	if strings.Contains(plainDoc, `"fixes"`) {
		t.Errorf("plain host doctor --json unexpectedly included fixes:\n%s", plainDoc)
	}
	if err := schema.Validate("host_doctor", []byte(plainDoc)); err != nil {
		t.Errorf("plain host doctor --json failed validation: %v", err)
	}
	fixDoc := okJSON(t, "host", "doctor", "box", "--fix", "-y", "--json")
	if !strings.Contains(fixDoc, `"fixes"`) {
		t.Errorf("host doctor --fix -y --json omitted fixes:\n%s", fixDoc)
	}
	if err := schema.Validate("host_doctor", []byte(fixDoc)); err != nil {
		t.Errorf("host doctor --fix -y --json failed validation: %v\n%s", err, fixDoc)
	}
	var baseInfo client.HostInfo
	if err := json.Unmarshal([]byte(plainDoc), &baseInfo); err != nil {
		t.Fatalf("decode host doctor info: %v", err)
	}
	for _, empty := range [][]api.Fix{nil, {}} {
		emptyFixJSON, err := versioned(mapHostDoctor(baseInfo, empty, true))
		if err != nil {
			t.Fatalf("versioned(mapHostDoctor empty fixes): %v", err)
		}
		var fixObj map[string]any
		if err := json.Unmarshal(emptyFixJSON, &fixObj); err != nil {
			t.Fatalf("decode empty fixes json: %v", err)
		}
		fixesVal, ok := fixObj["fixes"].([]any)
		if !ok || len(fixesVal) != 0 {
			t.Errorf("host doctor --fix -y --json empty fixes (%#v) = %#v, want []\n%s", empty, fixObj["fixes"], emptyFixJSON)
		}
		if err := schema.Validate("host_doctor", emptyFixJSON); err != nil {
			t.Errorf("host doctor --fix -y --json empty fixes failed validation: %v\n%s", err, emptyFixJSON)
		}
	}

	// fork --json output validates against the registered fork schema.
	now := time.Now().UTC()
	child := client.Session{
		ID: "abcd2345", Name: "auth-1", Agent: "claude", Cwd: "/work",
		State: api.StateWorking, CreatedAt: now, Since: now, Alive: true,
		Cols: 80, Rows: 24, ForkOf: "src12345", ForkOfName: "auth-fix",
	}
	forkOut, err := captureStdoutErr(t, func() error {
		return printForkJSON(forkCmd(), client.Host{Name: "box"}, &client.ForkResult{
			Source: "src12345", SourceName: "auth-fix",
			Children: []client.ForkItem{{Name: "auth-1", Session: &child}},
		}, nil)
	})
	if err != nil {
		t.Fatalf("printForkJSON: %v", err)
	}
	if err := schema.Validate("fork", []byte(forkOut)); err != nil {
		t.Errorf("fork --json failed validation: %v\n%s", err, forkOut)
	}
}

func captureStdoutErr(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	var ret error
	out := captureStdoutFork(t, func() { ret = fn() })
	return out, ret
}

func TestAPIStdioEndToEnd(t *testing.T) {
	th := newTestHost(t)
	th.h.Install(client.HelperVersion(), "")

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var errBuf bytes.Buffer
	cmd := RootWithIO(&IOStreams{In: inR, Out: outW, ErrOut: &errBuf})
	cmd.SetArgs([]string{"api", "--stdio"})
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan error, 1)
	go func() {
		err := cmd.ExecuteContext(ctx)
		_ = outW.Close()
		done <- err
	}()

	type rpcMsg struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id,omitempty"`
		Method  string          `json:"method,omitempty"`
		Params  json.RawMessage `json:"params,omitempty"`
		Result  json.RawMessage `json:"result,omitempty"`
		Error   *struct {
			Code    int             `json:"code"`
			Message string          `json:"message"`
			Data    json.RawMessage `json:"data,omitempty"`
		} `json:"error,omitempty"`
	}

	lines := make(chan string, 128)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(outR)
		sc.Buffer(make([]byte, 64<<10), 4<<20)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()

	t.Cleanup(func() {
		_ = inW.Close()
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("api --stdio exited with error: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("api --stdio did not exit after stdin close")
		}
		_ = outR.Close()
	})

	var eventNotes []schema.APIEventNotification
	call := func(id int, method string, params any) rpcMsg {
		t.Helper()
		req := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
		if params != nil {
			req["params"] = params
		}
		raw, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(inW, string(raw)+"\n"); err != nil {
			t.Fatalf("write %s: %v", method, err)
		}
		wantID := fmt.Sprintf("%d", id)
		deadline := time.After(15 * time.Second)
		for {
			select {
			case line, ok := <-lines:
				if !ok {
					t.Fatalf("stdout closed while waiting for %s", method)
				}
				var m rpcMsg
				if err := json.Unmarshal([]byte(line), &m); err != nil {
					t.Fatalf("invalid JSON from api --stdio: %v\nline=%q", err, line)
				}
				if len(m.ID) == 0 && m.Method != "" {
					switch m.Method {
					case "api.progress":
						if err := schema.Validate("api_progress", m.Params); err != nil {
							t.Errorf("invalid api.progress: %v", err)
						}
					case "events.event":
						if err := schema.Validate("api_event", m.Params); err != nil {
							t.Errorf("invalid api_event: %v", err)
						}
						var ev schema.APIEventNotification
						if err := json.Unmarshal(m.Params, &ev); err == nil {
							eventNotes = append(eventNotes, ev)
						}
					}
					continue
				}
				if string(m.ID) == wantID {
					return m
				}
				t.Fatalf("unexpected response id %s while waiting for %s", string(m.ID), wantID)
			case <-deadline:
				t.Fatalf("timed out waiting for %s response", method)
			}
		}
	}

	// 1. Discover and list hosts.
	disc := call(1, "api.discover", nil)
	if disc.Error != nil || schema.Validate("api_discover", disc.Result) != nil {
		t.Fatalf("api.discover failed: err=%+v res=%s", disc.Error, disc.Result)
	}
	hostsResp := call(2, "hosts.list", nil)
	if hostsResp.Error != nil || schema.Validate("api_hosts", hostsResp.Result) != nil {
		t.Fatalf("hosts.list failed: err=%+v res=%s", hostsResp.Error, hostsResp.Result)
	}

	// 2. sessions.start refuses to run unwalled on box (WallFloor=none) with
	//    -32000 wall_floor (exit 5), and rejects downgrade with -32602.
	refused := call(3, "sessions.start", map[string]any{
		"host": "box",
		"name": "rpc-shell",
		"argv": []string{"/bin/sh"},
	})
	if refused.Error == nil || refused.Error.Code != -32000 {
		t.Fatalf("sessions.start on none-floor host: got %+v, want -32000", refused.Error)
	}
	var wallErr schema.Error
	if err := json.Unmarshal(refused.Error.Data, &wallErr); err != nil || wallErr.Code != "wall_floor" || wallErr.Exit != 5 {
		t.Fatalf("wall_floor error data = %+v (err=%v)", wallErr, err)
	}
	badDowngrade := call(30, "sessions.start", map[string]any{
		"host":      "box",
		"name":      "rpc-shell",
		"downgrade": true,
	})
	if badDowngrade.Error == nil || badDowngrade.Error.Code != -32602 {
		t.Fatalf("downgrade param: got %+v, want -32602", badDowngrade.Error)
	}

	// Start a real session on box via the CLI helper, then exercise every read,
	// send, peek, event stream and stop method over api --stdio.
	sessID := newSession(t, "rpc-shell", "/bin/sh")
	addr := "box/" + sessID

	// 3. List, show, send text and peek rendered screen lines via tui.RenderPlainScreen.
	listed := call(4, "sessions.list", map[string]any{"host": "box"})
	if listed.Error != nil || schema.Validate("api_sessions", listed.Result) != nil {
		t.Fatalf("sessions.list failed: err=%+v res=%s", listed.Error, listed.Result)
	}
	shown := call(5, "sessions.show", map[string]any{"session": addr})
	if shown.Error != nil || schema.Validate("session", shown.Result) != nil {
		t.Fatalf("sessions.show failed: err=%+v res=%s", shown.Error, shown.Result)
	}
	sent := call(6, "sessions.send", map[string]any{"session": addr, "text": "echo STDIO_API_PROOF"})
	if sent.Error != nil || schema.Validate("session", sent.Result) != nil {
		t.Fatalf("sessions.send failed: err=%+v res=%s", sent.Error, sent.Result)
	}

	var peeked schema.APISessionPeekResult
	foundProof := false
	for i := range 25 {
		p := call(100+i, "sessions.peek", map[string]any{"session": addr})
		if p.Error != nil {
			t.Fatalf("sessions.peek failed: %+v", p.Error)
		}
		if err := schema.Validate("api_session_peek", p.Result); err != nil {
			t.Fatalf("sessions.peek schema invalid: %v", err)
		}
		if err := json.Unmarshal(p.Result, &peeked); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.Join(peeked.Lines, "\n"), "STDIO_API_PROOF") {
			foundProof = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !foundProof || !peeked.Untrusted {
		t.Fatalf("peek did not capture rendered proof (untrusted=%v lines=%q)", peeked.Untrusted, peeked.Lines)
	}

	// 4. Snapshot events.watch, then open live events.watch, stop the session,
	//    receive events.event, and unwatch.
	snapWatch := call(70, "events.watch", map[string]any{"session": addr, "follow": false})
	if snapWatch.Error != nil || schema.Validate("api_events_watch", snapWatch.Result) != nil {
		t.Fatalf("events.watch snapshot failed: err=%+v res=%s", snapWatch.Error, snapWatch.Result)
	}
	watch := call(7, "events.watch", map[string]any{"session": addr, "follow": true})
	if watch.Error != nil || schema.Validate("api_events_watch", watch.Result) != nil {
		t.Fatalf("events.watch failed: err=%+v res=%s", watch.Error, watch.Result)
	}
	var watchRes schema.APIEventsWatchResult
	if err := json.Unmarshal(watch.Result, &watchRes); err != nil {
		t.Fatal(err)
	}

	stopped := call(8, "sessions.stop", map[string]any{"session": addr})
	if stopped.Error != nil || schema.Validate("session", stopped.Result) != nil {
		t.Fatalf("sessions.stop failed: err=%+v res=%s", stopped.Error, stopped.Result)
	}
	// Wait briefly for at least one live events.event notification from stopping the session.
	waitDeadline := time.After(5 * time.Second)
	for len(eventNotes) == 0 {
		select {
		case line, ok := <-lines:
			if !ok {
				t.Fatalf("stdout closed before live event arrived")
			}
			var m rpcMsg
			if err := json.Unmarshal([]byte(line), &m); err != nil {
				t.Fatalf("invalid notification JSON: %v", err)
			}
			if m.Method == "events.event" {
				if err := schema.Validate("api_event", m.Params); err != nil {
					t.Errorf("invalid api_event: %v", err)
				}
				var ev schema.APIEventNotification
				if err := json.Unmarshal(m.Params, &ev); err == nil {
					eventNotes = append(eventNotes, ev)
				}
			}
		case <-waitDeadline:
			t.Fatalf("timed out waiting for live events.event notification")
		}
	}
	if eventNotes[0].SubscriptionID != watchRes.SubscriptionID {
		t.Errorf("event subscription_id = %q, want %q", eventNotes[0].SubscriptionID, watchRes.SubscriptionID)
	}
	unwatch := call(9, "events.unwatch", map[string]any{"subscription_id": watchRes.SubscriptionID})
	if unwatch.Error != nil || schema.Validate("api_events_unwatch", unwatch.Result) != nil {
		t.Fatalf("events.unwatch failed: err=%+v res=%s", unwatch.Error, unwatch.Result)
	}

	// Stderr must remain completely empty (stdout purity + zero stray logs).
	if errBuf.Len() != 0 {
		t.Errorf("unexpected stderr from api --stdio: %q", errBuf.String())
	}
}
