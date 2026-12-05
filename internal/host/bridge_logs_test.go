package host

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/redact"
)

func TestBridgeSessionLogsMergesRedactsAndFilters(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", tmp)
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv("XDG_DATA_HOME", tmp)

	// Write an alerts file containing secrets that must be redacted before leaving the host.
	if err := alerts.Save(paths.AlertsConfig(), api.AlertsConfig{
		Destinations: []api.AlertDestination{{
			Type:  "ntfy",
			URL:   "https://ntfy.example.com/secret-topic-999",
			Token: "tk_super_secret_token_42",
		}},
	}); err != nil {
		t.Fatal(err)
	}

	primaryID := api.NewSessionID()
	childID := api.NewSessionID()
	unwalledID := api.NewSessionID()
	now := time.Now().UTC()

	for _, m := range []*Manifest{
		{
			Schema: 1, ID: primaryID, Name: "app", Agent: AgentInfo{Kind: "claude"}, Cwd: "/work",
			CreatedAt: now.Add(-2 * time.Hour),
			Status:    Status{State: StateStopped, Since: now.Add(-5 * time.Minute)},
			Wall:      &WallRecord{Level: api.LevelProcess, Driver: "process"},
		},
		{
			Schema: 1, ID: childID, Name: "child", SandboxOf: primaryID, Agent: AgentInfo{Kind: "shell"}, Cwd: "/work",
			CreatedAt: now.Add(-time.Hour),
			Status:    Status{State: StateWorking, Since: now.Add(-time.Minute)},
			Wall:      &WallRecord{Level: api.LevelProcess, Driver: "process"},
		},
		{
			Schema: 1, ID: unwalledID, Name: "plain", Agent: AgentInfo{Kind: "shell"}, Cwd: "/tmp",
			CreatedAt: now.Add(-time.Hour),
			Status:    Status{State: StateStopped, Since: now.Add(-time.Minute)},
		},
	} {
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}
	}

	tOld := now.Add(-2 * time.Hour).Format(time.RFC3339)
	t1 := now.Add(-10 * time.Minute).Format(time.RFC3339)
	t2 := now.Add(-9 * time.Minute).Format(time.RFC3339)
	t3 := now.Add(-8 * time.Minute).Format(time.RFC3339)
	t4 := now.Add(-7 * time.Minute).Format(time.RFC3339)

	// Primary: rotated holder.log.1 + holder.log + supervisor.log + setup.log.
	writeSessionLogFixture(t, paths.HolderLog(primaryID)+".1",
		"time="+tOld+" level=INFO msg=\"old rotated line\"\n")
	writeSessionLogFixture(t, paths.HolderLog(primaryID),
		"time="+t1+" level=INFO msg=\"holder started\" pid=100\n"+
			"time="+t4+" level=WARN msg=\"alert send failed\" url=\"https://ntfy.example.com/secret-topic-999\" token=\"tk_super_secret_token_42\" err=\"HTTP 401: {\\\"echo\\\":\\\"secret-body\\\"}\"\n")
	writeSessionLogFixture(t, paths.SupervisorLog(primaryID),
		"time="+t2+" level=INFO msg=\"sandbox ready\" wall=process\n")
	writeSessionLogFixture(t, paths.SetupLog(primaryID),
		t3+" installing dependencies\nplain setup continuation\n")

	// Child: own holder.log; should also inherit primary's supervisor.log.
	writeSessionLogFixture(t, paths.HolderLog(childID),
		"time="+t3+" level=INFO msg=\"child holder started\"\n")

	// Unwalled session: holder.log only.
	writeSessionLogFixture(t, paths.HolderLog(unwalledID),
		"time="+t1+" level=INFO msg=\"unwalled holder ready\"\n")

	_, br, bw := startBridgePipe(t)
	call := func(id uint64, args api.SessionLogsArgs) proto.Response {
		raw, _ := json.Marshal(args)
		if err := bw.WriteJSON(proto.TRequest, proto.Request{ID: id, Op: api.OpLogs, Args: raw}); err != nil {
			t.Fatal(err)
		}
		f, err := proto.Read(br)
		if err != nil {
			t.Fatal(err)
		}
		var resp proto.Response
		if err := json.Unmarshal(f.Payload, &resp); err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 1. Primary snapshot merges rotated + active holder, supervisor and setup in time order,
	//    and redacts alert tokens, URL paths and HTTP error bodies.
	resp := call(1, api.SessionLogsArgs{ID: primaryID})
	if !resp.OK {
		t.Fatalf("logs primary failed: %+v", resp.Error)
	}
	var res api.SessionLogsResult
	if err := json.Unmarshal(resp.Result, &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Entries) != 6 {
		t.Fatalf("primary entries = %d (%+v), want 6", len(res.Entries), res.Entries)
	}
	wantOrder := []struct{ src, msg string }{
		{api.LogSourceHolder, "old rotated line"},
		{api.LogSourceHolder, "holder started"},
		{api.LogSourceSupervisor, "sandbox ready"},
		{api.LogSourceSetup, "installing dependencies"},
		{api.LogSourceSetup, "plain setup continuation"},
		{api.LogSourceHolder, "alert send failed"},
	}
	for i, w := range wantOrder {
		if res.Entries[i].Source != w.src || res.Entries[i].Message != w.msg {
			t.Errorf("entry[%d] = (%q, %q), want (%q, %q)", i, res.Entries[i].Source, res.Entries[i].Message, w.src, w.msg)
		}
	}
	last := res.Entries[5]
	joined, _ := json.Marshal(last)
	for _, secret := range []string{"tk_super_secret_token_42", "secret-topic-999", "secret-body"} {
		if strings.Contains(string(joined), secret) {
			t.Errorf("redaction leaked %q in %s", secret, joined)
		}
	}
	if last.Fields["token"] != alerts.Hidden || !strings.Contains(last.Fields["err"], alerts.Hidden) {
		t.Errorf("expected redacted fields, got %+v", last.Fields)
	}

	// 2. --since drops the 2h-old rotated line while keeping the recent entries.
	resp = call(2, api.SessionLogsArgs{ID: primaryID, Since: "30m"})
	if !resp.OK {
		t.Fatalf("logs --since failed: %+v", resp.Error)
	}
	res = api.SessionLogsResult{}
	if err := json.Unmarshal(resp.Result, &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Entries) != 5 {
		t.Fatalf("--since 30m entries = %d, want 5", len(res.Entries))
	}

	// 3. Child session merges its own holder.log with its primary's supervisor.log.
	resp = call(3, api.SessionLogsArgs{ID: childID})
	if !resp.OK {
		t.Fatalf("logs child failed: %+v", resp.Error)
	}
	res = api.SessionLogsResult{}
	if err := json.Unmarshal(resp.Result, &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Entries) != 2 || res.Entries[0].Source != api.LogSourceSupervisor || res.Entries[1].Source != api.LogSourceHolder {
		t.Fatalf("child entries = %+v, want [supervisor, holder]", res.Entries)
	}

	// 4. Unwalled session works cleanly too.
	resp = call(4, api.SessionLogsArgs{ID: unwalledID})
	if !resp.OK {
		t.Fatalf("logs unwalled failed: %+v", resp.Error)
	}
	res = api.SessionLogsResult{}
	if err := json.Unmarshal(resp.Result, &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Entries) != 1 || res.Entries[0].Message != "unwalled holder ready" {
		t.Fatalf("unwalled entries = %+v", res.Entries)
	}

	// 5. Missing session returns not_found.
	resp = call(5, api.SessionLogsArgs{ID: "nosuch11"})
	if resp.OK || resp.Error == nil || resp.Error.Code != "not_found" {
		t.Fatalf("missing session resp = %+v, want not_found", resp)
	}
}

func TestBridgeSessionLogsWatchFollowsAppendsAndRotation(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", tmp)
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv("XDG_DATA_HOME", tmp)

	id := api.NewSessionID()
	now := time.Now().UTC()
	m := &Manifest{
		Schema: 1, ID: id, Name: "watch-test", Agent: AgentInfo{Kind: "claude"}, Cwd: "/work",
		CreatedAt: now,
		Status:    Status{State: StateWorking, Since: now},
		Wall:      &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	writeSessionLogFixture(t, paths.HolderLog(id),
		"time="+now.Add(-time.Minute).Format(time.RFC3339)+" level=INFO msg=\"first holder\"\n")

	cliConn, br, bw := startBridgePipe(t)
	rawArgs, _ := json.Marshal(api.SessionLogsArgs{ID: id, Follow: true})
	if err := bw.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: api.OpLogsWatch, Args: rawArgs}); err != nil {
		t.Fatal(err)
	}
	f, err := proto.Read(br)
	if err != nil {
		t.Fatal(err)
	}
	var resp proto.Response
	if err := json.Unmarshal(f.Payload, &resp); err != nil || !resp.OK {
		t.Fatalf("logs.watch response = %+v err=%v", resp, err)
	}

	cliLink := link.New(&bufferedNetConn{Conn: cliConn, br: br}, link.Guest, link.Options{
		Opener:               link.BridgeOpener(),
		AllowVersionMismatch: true,
		MaxSupervisorStreams: 4,
		MaxGuestStreams:      1,
	})
	defer cliLink.Close()

	actx, acancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer acancel()
	st, err := cliLink.Accept(actx)
	if err != nil {
		t.Fatalf("Accept stream: %v", err)
	}
	defer st.Close()

	gotCh := make(chan api.SessionLogEntry, 8)
	go func() {
		sc := bufio.NewScanner(st)
		for sc.Scan() {
			var e api.SessionLogEntry
			if json.Unmarshal(sc.Bytes(), &e) == nil {
				gotCh <- e
			}
		}
	}()

	waitEntry := func(wantSrc, wantMsg string) {
		t.Helper()
		select {
		case got := <-gotCh:
			if got.Source != wantSrc || got.Message != wantMsg {
				t.Fatalf("got (%q, %q), want (%q, %q)", got.Source, got.Message, wantSrc, wantMsg)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for (%q, %q)", wantSrc, wantMsg)
		}
	}

	// Initial snapshot entry.
	waitEntry(api.LogSourceHolder, "first holder")

	// Append to supervisor.log (newly created file in same session dir).
	appendLine(t, paths.SupervisorLog(id),
		"time="+now.Format(time.RFC3339)+" level=WARN msg=\"supervisor notice\"\n")
	waitEntry(api.LogSourceSupervisor, "supervisor notice")

	// Append to setup.log (plain line).
	appendLine(t, paths.SetupLog(id), "running setup hook\n")
	waitEntry(api.LogSourceSetup, "running setup hook")

	// Rotate holder.log -> holder.log.1 and write a new holder.log.
	if err := os.Rename(paths.HolderLog(id), paths.HolderLog(id)+".1"); err != nil {
		t.Fatal(err)
	}
	appendLine(t, paths.HolderLog(id),
		"time="+now.Add(time.Second).Format(time.RFC3339)+" level=INFO msg=\"after rotation\"\n")
	waitEntry(api.LogSourceHolder, "after rotation")

	// Replacing a watched log file with a symlink triggers a drain error on
	// follow; serveBridgeLinkStream must refuse the stream (link.ErrRefused)
	// rather than closing cleanly as EOF.
	scanErrCh := make(chan error, 1)
	if err := os.Remove(paths.HolderLog(id)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(paths.SetupLog(id), paths.HolderLog(id)); err != nil {
		t.Fatal(err)
	}
	// Replace the scanner check using a fresh bridge stream directly.
	_ = st.Close()
	_ = cliLink.Close()

	cliConn2, srvConn2 := net.Pipe()
	t.Cleanup(func() {
		_ = cliConn2.Close()
		_ = srvConn2.Close()
	})
	go func() {
		b2 := &bridge{w: proto.NewWriter(srvConn2), rawIn: srvConn2}
		b2.serveBridgeLinkStream(
			context.Background(),
			1,
			api.SessionLogsArgs{ID: id, Follow: true},
			bufio.NewReader(srvConn2),
			srvConn2,
			nil,
			true,
			[]string{filepath.Dir(paths.HolderLog(id))},
			func(context.Context, *link.Stream) error {
				return errors.New("redaction failed")
			},
		)
		_ = srvConn2.Close()
	}()
	br2 := bufio.NewReader(cliConn2)
	if _, err := proto.Read(br2); err != nil {
		t.Fatalf("read error-stream response: %v", err)
	}
	cliLink2 := link.New(&bufferedNetConn{Conn: cliConn2, br: br2}, link.Guest, link.Options{
		Opener:               link.BridgeOpener(),
		AllowVersionMismatch: true,
		MaxSupervisorStreams: 4,
		MaxGuestStreams:      1,
	})
	defer cliLink2.Close()
	st2, err := cliLink2.Accept(actx)
	if err != nil {
		t.Fatalf("Accept error stream: %v", err)
	}
	defer st2.Close()
	go func() {
		sc := bufio.NewScanner(st2)
		for sc.Scan() {
		}
		scanErrCh <- sc.Err()
	}()
	select {
	case serr := <-scanErrCh:
		if !errors.Is(serr, link.ErrRefused) {
			t.Fatalf("follow stream error = %v, want link.ErrRefused", serr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for refused follow stream")
	}
}

func writeSessionLogFixture(t *testing.T, path, body string) {
	t.Helper()
	if err := paths.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func appendLine(t *testing.T, path, line string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(line); err != nil {
		t.Fatal(err)
	}
}

func TestSetupLogSinkAndBridgeLogsRedactSecretsAndTokenShapes(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", tmp)
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv("XDG_DATA_HOME", tmp)

	id := api.NewSessionID()
	const exposedVal = "dummy-secret-4242"
	const escapedVal = `Tok+1/2=A&b<"C"`
	ghp := "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"
	ant := "sk-ant-" + "api03-" + strings.Repeat("Ab12_cd34-", 8) + "Ab12_cd34X"

	// 1. Setup log sink redacts exposed secrets (raw/JSON/URL) and token shapes
	// before writing a single byte to setup.log on disk.
	h := &Holder{
		id:        id,
		secretEnv: []string{"LOGCHK_DUMMY=" + exposedVal, "ESC=" + escapedVal},
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	h.setup.outR = outR
	h.captureSetupSecrets()
	rules := h.setup.secretRules
	h.setup.secretRules = nil
	_ = outR.Close()
	_ = outW.Close()

	sink := h.newSetupLogSink(rules)
	jsonEsc, _ := json.Marshal(escapedVal)
	urlEsc := url.QueryEscape(escapedVal)
	sink.write([]byte("env value: " + exposedVal + "\n"))
	sink.write([]byte("json=" + string(jsonEsc) + " url=" + urlEsc + "\n"))
	sink.write([]byte("token " + ghp + "\n"))
	sink.write([]byte("key " + ant + "\n"))
	sink.close()
	redact.ClearRules(rules)

	onDisk, err := os.ReadFile(paths.SetupLog(id))
	if err != nil {
		t.Fatalf("read setup.log: %v", err)
	}
	diskStr := string(onDisk)
	for _, leak := range []string{exposedVal, escapedVal, urlEsc, ghp, ant} {
		if strings.Contains(diskStr, leak) {
			t.Errorf("setup.log on disk leaked %q:\n%s", leak, diskStr)
		}
	}
	for _, want := range []string{
		redact.Placeholder,
		redact.PlaceholderForPattern("github-pat"),
		redact.PlaceholderForPattern("anthropic-api-key"),
	} {
		if !strings.Contains(diskStr, want) {
			t.Errorf("setup.log missing %q:\n%s", want, diskStr)
		}
	}

	// 2. Host-side bridge logs also redacts token shapes and host-held Codex
	// subscription tokens even in older or externally written log files.
	const subAccess = "codex-host-access-secret-9999"
	codexDir := filepath.Join(tmp, ".codex")
	if err := os.MkdirAll(codexDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(codexDir, "auth.json"), []byte(`{"tokens":{"access_token":"`+subAccess+`"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &Manifest{
		Schema: 1, ID: id, Name: "codex-sec", Agent: AgentInfo{Kind: "codex"}, Cwd: "/work",
		CreatedAt: time.Now().UTC(),
		Status:    Status{State: StateStopped, Since: time.Now().UTC()},
		Wall:      &WallRecord{Level: api.LevelProcess, Driver: "process", SubscriptionAuth: "host"},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	writeSessionLogFixture(t, paths.HolderLog(id),
		"time="+time.Now().UTC().Format(time.RFC3339)+" level=WARN msg=\"leaked "+subAccess+" and "+ghp+" and "+ant+"\"\n")

	_, br, bw := startBridgePipe(t)
	rawArgs, _ := json.Marshal(api.SessionLogsArgs{ID: id})
	if err := bw.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: api.OpLogs, Args: rawArgs}); err != nil {
		t.Fatal(err)
	}
	f, err := proto.Read(br)
	if err != nil {
		t.Fatal(err)
	}
	var resp proto.Response
	if err := json.Unmarshal(f.Payload, &resp); err != nil || !resp.OK {
		t.Fatalf("logs resp = %+v err=%v", resp, err)
	}
	var gotLogs api.SessionLogsResult
	if err := json.Unmarshal(resp.Result, &gotLogs); err != nil {
		t.Fatalf("unmarshal SessionLogsResult: %v", err)
	}
	var msgBuf strings.Builder
	for _, e := range gotLogs.Entries {
		msgBuf.WriteString(e.Message)
		msgBuf.WriteByte('\n')
	}
	body := msgBuf.String()
	for _, leak := range []string{subAccess, ghp, ant} {
		if strings.Contains(body, leak) {
			t.Errorf("bridge logs leaked %q:\n%s", leak, body)
		}
	}
	for _, want := range []string{
		redact.Placeholder,
		redact.PlaceholderForPattern("github-pat"),
		redact.PlaceholderForPattern("anthropic-api-key"),
	} {
		if !strings.Contains(body, want) {
			t.Errorf("bridge logs missing %q:\n%s", want, body)
		}
	}
}
