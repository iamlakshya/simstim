package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/redact"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestLogsValidationSnapshotJSONAndRedaction(t *testing.T) {
	th := newTestHost(t)
	t.Setenv("NO_COLOR", "1")
	t.Setenv(noInputEnv, "1")

	// Missing session with input off fails with exit code 2 and a Try: line.
	if got, code := lineErr(t, "logs"); code != 2 || !strings.Contains(got, "Try:") {
		t.Fatalf("logs without session: code=%d out=%q", code, got)
	}
	// Bad --since fails with exit code 2.
	if got, code := lineErr(t, "logs", "box/web", "--since", "notaduration"); code != 2 || !strings.Contains(got, "not a valid duration") {
		t.Fatalf("logs bad --since: code=%d out=%q", code, got)
	}

	// Write an alerts file on the fake host so redaction is exercised end-to-end.
	const testAlertToken = "fake-alert-token-for-tests"
	alertsPath := filepath.Join(th.h.Home, ".config", brand.Name, "alerts.toml")
	if err := alerts.Save(alertsPath, api.AlertsConfig{
		Destinations: []api.AlertDestination{{
			Type:  "ntfy",
			URL:   "https://ntfy.example.com/private-chan",
			Token: testAlertToken,
		}},
	}); err != nil {
		t.Fatal(err)
	}

	// Create a stopped session with holder.log, supervisor.log and setup.log.
	id := api.NewSessionID()
	sessDir := filepath.Join(th.h.Home, ".local", "state", brand.Name, "sessions", id)
	if err := os.MkdirAll(sessDir, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	m := host.Manifest{
		Schema: 1, ID: id, Name: "auth-fix", Agent: host.AgentInfo{Kind: "claude"}, Cwd: "/work/app",
		CreatedAt: now.Add(-2 * time.Hour),
		Status:    host.Status{State: host.StateStopped, Since: now.Add(-5 * time.Minute)},
		Wall:      &host.WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	mb, _ := json.Marshal(m)
	if err := os.WriteFile(filepath.Join(sessDir, "manifest.json"), mb, 0o600); err != nil {
		t.Fatal(err)
	}

	tOld := now.Add(-2 * time.Hour).Format(time.RFC3339)
	t1 := now.Add(-10 * time.Minute).Format(time.RFC3339)
	t2 := now.Add(-9 * time.Minute).Format(time.RFC3339)
	t3 := now.Add(-8 * time.Minute).Format(time.RFC3339)

	if err := os.WriteFile(filepath.Join(sessDir, "holder.log"), []byte(
		"time="+tOld+" level=INFO msg=\"old holder event\"\n"+
			"time="+t1+" level=WARN msg=\"alert retry\" token=\""+testAlertToken+"\" detail=\""+hostile+"\"\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sessDir, "supervisor.log"), []byte(
		"time="+t2+" level=INFO msg=\"sandbox started\" wall=process\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sessDir, "setup.log"), []byte(
		t3+" installing tools\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	// Plain text merges all three sources, cleans hostile bytes, and redacts alert tokens.
	out := ok(t, "logs", "box/auth-fix")
	noHostBits(t, "logs", out)
	if strings.Contains(out, testAlertToken) {
		t.Errorf("logs leaked alert token:\n%s", out)
	}
	for _, want := range []string{"holder", "old holder event", "alert retry", "supervisor", "sandbox started", "wall=process", "setup", "installing tools"} {
		if !strings.Contains(out, want) {
			t.Errorf("logs output missing %q:\n%s", want, out)
		}
	}

	// --since filters out the 2h-old entry.
	recent := ok(t, "logs", "box/auth-fix", "--since", "30m")
	if strings.Contains(recent, "old holder event") || !strings.Contains(recent, "sandbox started") {
		t.Errorf("logs --since 30m unexpected:\n%s", recent)
	}

	// --json validates against the session_log schema and never leaks tokens.
	rawJSON := okJSON(t, "logs", "box/auth-fix", "--since", "30m", "--json")
	if strings.Contains(rawJSON, testAlertToken) {
		t.Errorf("logs --json leaked alert token:\n%s", rawJSON)
	}
	if err := schema.ValidateCLIOutput("session_log", []byte(rawJSON)); err != nil {
		t.Fatalf("logs --json failed schema validation: %v\n%s", err, rawJSON)
	}
	var items []schema.SessionLogEntry
	if err := json.Unmarshal([]byte(rawJSON), &items); err != nil {
		t.Fatalf("unmarshal logs json: %v\n%s", err, rawJSON)
	}
	if len(items) != 3 || items[0].Source != api.LogSourceHolder || items[1].Source != api.LogSourceSupervisor || items[2].Source != api.LogSourceSetup {
		t.Fatalf("unexpected logs json entries: %+v", items)
	}
	for i, it := range items {
		if it.V != schema.Version {
			t.Errorf("items[%d].V = %d, want %d", i, it.V, schema.Version)
		}
	}
}

func TestLogsFollowStreamsNDJSONAndValidatesSchema(t *testing.T) {
	th := newTestHost(t)
	id := newSession(t, "web", "/bin/sh")
	sessDir := filepath.Join(th.h.Home, ".local", "state", brand.Name, "sessions", id)
	now := time.Now().UTC()
	if err := os.WriteFile(filepath.Join(sessDir, "supervisor.log"), []byte(
		"time="+now.Format(time.RFC3339)+" level=INFO msg=\"stream line one\"\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	pr, pw := io.Pipe()
	cmd := Root()
	cmd.SetOut(pw)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"logs", "box/web", "--follow", "--json"})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		err := cmd.ExecuteContext(ctx)
		_ = pw.Close()
		errCh <- err
	}()

	lineCh := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(pr)
		for sc.Scan() {
			lineCh <- sc.Text()
		}
		close(lineCh)
	}()

	waitMatch := func(wantSrc, wantMsg string) {
		t.Helper()
		for {
			select {
			case line, ok := <-lineCh:
				if !ok {
					t.Fatalf("stream closed before (%q, %q)", wantSrc, wantMsg)
				}
				if err := schema.Validate("session_log", []byte(line)); err != nil {
					t.Errorf("NDJSON line failed schema validation: %v\n%s", err, line)
				}
				var item schema.SessionLogEntry
				if err := json.Unmarshal([]byte(line), &item); err != nil {
					t.Fatalf("decode NDJSON line: %v", err)
				}
				if item.Source == wantSrc && item.Message == wantMsg {
					return
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("timed out waiting for (%q, %q)", wantSrc, wantMsg)
			}
		}
	}

	// Wait for the initial snapshot entry to confirm logs.watch is active.
	waitMatch(api.LogSourceSupervisor, "stream line one")

	// Append a live line to setup.log and verify it streams immediately.
	f, err := os.OpenFile(filepath.Join(sessDir, "setup.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(now.Add(time.Second).Format(time.RFC3339) + " live setup line\n")
	_ = f.Close()

	waitMatch(api.LogSourceSetup, "live setup line")

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("logs --follow --json: %v", err)
	}
}

func TestLogsRedactsSessionSecretsEscapedFormsTokenShapesAndFollow(t *testing.T) {
	th := newTestHost(t)
	t.Setenv("NO_COLOR", "1")
	t.Setenv(noInputEnv, "1")

	const exposedVal = "dummy-secret-4242"
	const escapedVal = `Tok+1/2=A&b<"C"`
	ghp := "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"
	ant := "sk-ant-" + "api03-" + strings.Repeat("Ab12_cd34-", 8) + "Ab12_cd34X"

	// Configure client-side [secrets] in config.toml so defence-in-depth redaction runs.
	cfgDir := filepath.Join(os.Getenv("XDG_CONFIG_HOME"), brand.Name)
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgToml := "[secrets]\n" +
		"LOGCHK_DUMMY = \"printf '%s' 'dummy-secret-4242'\"\n" +
		"ESCAPED_SECRET = \"printf '%s' 'Tok+1/2=A&b<\\\"C\\\"'\"\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(cfgToml), 0o600); err != nil {
		t.Fatal(err)
	}

	id := newSession(t, "sec-test", "/bin/sh")
	sessDir := filepath.Join(th.h.Home, ".local", "state", brand.Name, "sessions", id)
	now := time.Now().UTC()

	jsonWrapped, _ := json.Marshal(escapedVal)
	urlEsc := url.QueryEscape(escapedVal)
	setupContent := strings.Join([]string{
		now.Format(time.RFC3339) + " env value: " + exposedVal,
		now.Add(time.Second).Format(time.RFC3339) + " json=" + string(jsonWrapped) + " url=https://example.invalid/?k=" + urlEsc,
		now.Add(2*time.Second).Format(time.RFC3339) + " token " + ghp,
		now.Add(3*time.Second).Format(time.RFC3339) + " anthropic " + ant,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(sessDir, "setup.log"), []byte(setupContent), 0o600); err != nil {
		t.Fatal(err)
	}

	leaks := []string{exposedVal, escapedVal, urlEsc, "Tok+1/2", ghp, ant}
	assertClean := func(label, text string) {
		t.Helper()
		for _, bad := range leaks {
			if strings.Contains(text, bad) {
				t.Errorf("%s leaked %q:\n%s", label, bad, text)
			}
		}
		for _, want := range []string{
			redact.Placeholder,
			redact.PlaceholderForPattern("github-pat"),
			redact.PlaceholderForPattern("anthropic-api-key"),
		} {
			if !strings.Contains(text, want) {
				t.Errorf("%s missing placeholder %q:\n%s", label, want, text)
			}
		}
	}

	// 1. Plain-text snapshot.
	assertClean("logs", ok(t, "logs", "box/sec-test"))

	// 2. JSON snapshot (validates against session_log schema).
	rawJSON := okJSON(t, "logs", "box/sec-test", "--json")
	if err := schema.ValidateCLIOutput("session_log", []byte(rawJSON)); err != nil {
		t.Fatalf("logs --json failed schema: %v\n%s", err, rawJSON)
	}
	for _, bad := range leaks {
		if strings.Contains(rawJSON, bad) {
			t.Errorf("logs --json raw leaked %q:\n%s", bad, rawJSON)
		}
	}
	var jsonItems []schema.SessionLogEntry
	if err := json.Unmarshal([]byte(rawJSON), &jsonItems); err != nil {
		t.Fatalf("decode logs --json: %v", err)
	}
	var decodedJSON strings.Builder
	for _, it := range jsonItems {
		decodedJSON.WriteString(it.Message)
		decodedJSON.WriteByte('\n')
	}
	assertClean("logs --json", decodedJSON.String())

	// 3. Follow mode (--follow --json): live appended secrets and tokens are redacted too.
	pr, pw := io.Pipe()
	cmd := Root()
	cmd.SetOut(pw)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"logs", "box/sec-test", "--follow", "--json"})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		err := cmd.ExecuteContext(ctx)
		_ = pw.Close()
		errCh <- err
	}()
	lineCh := make(chan string, 32)
	go func() {
		sc := bufio.NewScanner(pr)
		for sc.Scan() {
			lineCh <- sc.Text()
		}
		close(lineCh)
	}()

	var seenRaw, seenDecoded strings.Builder
	waitSub := func(substr string) {
		t.Helper()
		for {
			select {
			case line, ok := <-lineCh:
				if !ok {
					t.Fatalf("follow stream closed before %q; saw:\n%s", substr, seenDecoded.String())
				}
				if err := schema.Validate("session_log", []byte(line)); err != nil {
					t.Errorf("follow NDJSON failed schema: %v\n%s", err, line)
				}
				var it schema.SessionLogEntry
				if err := json.Unmarshal([]byte(line), &it); err != nil {
					t.Fatalf("decode follow NDJSON: %v\n%s", err, line)
				}
				seenRaw.WriteString(line + "\n")
				seenDecoded.WriteString(it.Message + "\n")
				if strings.Contains(it.Message, substr) {
					return
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("timed out waiting for %q in follow stream; saw:\n%s", substr, seenDecoded.String())
			}
		}
	}

	// Wait for initial snapshot entries, then append live lines containing secrets and tokens.
	waitSub(redact.PlaceholderForPattern("anthropic-api-key"))
	f, err := os.OpenFile(filepath.Join(sessDir, "setup.log"), os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(now.Add(4*time.Second).Format(time.RFC3339) + " live_follow " + exposedVal + " " + urlEsc + " " + ghp + " " + ant + "\n")
	_ = f.Close()

	waitSub("live_follow")
	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("logs --follow --json: %v", err)
	}
	for _, bad := range leaks {
		if strings.Contains(seenRaw.String(), bad) {
			t.Errorf("logs --follow --json raw leaked %q:\n%s", bad, seenRaw.String())
		}
	}
	assertClean("logs --follow --json", seenDecoded.String())
}

func TestLogsFailsClosedOnCorruptConfig(t *testing.T) {
	th := newTestHost(t)
	t.Setenv("NO_COLOR", "1")
	t.Setenv(noInputEnv, "1")

	id := api.NewSessionID()
	sessDir := filepath.Join(th.h.Home, ".local", "state", brand.Name, "sessions", id)
	if err := os.MkdirAll(sessDir, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	m := host.Manifest{
		Schema: 1, ID: id, Name: "cfg-err", Agent: host.AgentInfo{Kind: "claude"}, Cwd: "/work/app",
		CreatedAt: now.Add(-time.Minute),
		Status:    host.Status{State: host.StateStopped, Since: now.Add(-10 * time.Second)},
	}
	mb, _ := json.Marshal(m)
	if err := os.WriteFile(filepath.Join(sessDir, "manifest.json"), mb, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sessDir, "setup.log"), []byte(now.Format(time.RFC3339)+" SECRET_SHOULD_NOT_PRINT\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgDir := os.Getenv("XDG_CONFIG_HOME")
	cfgPath := filepath.Join(cfgDir, brand.Name, "config.toml")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte("[broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{
		{"logs", "box/cfg-err"},
		{"logs", "box/cfg-err", "--follow"},
	} {
		var outBuf, errBuf bytes.Buffer
		cmd := Root()
		cmd.SetOut(&outBuf)
		cmd.SetErr(&errBuf)
		cmd.SetArgs(args)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := cmd.ExecuteContext(ctx)
		cancel()
		if err == nil {
			t.Fatalf("%v succeeded despite corrupt config.toml (stdout=%q stderr=%q)", args, outBuf.String(), errBuf.String())
		}
		if strings.Contains(outBuf.String(), "SECRET_SHOULD_NOT_PRINT") {
			t.Fatalf("%v printed unredacted log entry despite corrupt config.toml: %q", args, outBuf.String())
		}
	}

	// Repair config.toml and verify logs --follow passes WithoutWake to WatchSessionLogs.
	if err := os.WriteFile(cfgPath, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	origWatch := watchSessionLogs
	t.Cleanup(func() { watchSessionLogs = origWatch })
	var watchCalled, wakeAllowed bool
	watchSessionLogs = func(wctx context.Context, _ client.Host, _ api.SessionLogsArgs, _ func(api.SessionLogEntry) error) error {
		watchCalled = true
		wakeAllowed = client.WakeAllowed(wctx)
		return nil
	}
	cmd := Root()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"logs", "box/cfg-err", "--follow"})
	if err := cmd.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("logs --follow: %v", err)
	}
	if !watchCalled || wakeAllowed {
		t.Fatalf("watchSessionLogs called=%v wakeAllowed=%v, want called=true wakeAllowed=false", watchCalled, wakeAllowed)
	}
}

func TestLogsUnresolvedSecretWarningFormatsJSONAndText(t *testing.T) {
	th := newTestHost(t)
	t.Setenv("NO_COLOR", "1")
	t.Setenv(noInputEnv, "1")

	id := api.NewSessionID()
	sessDir := filepath.Join(th.h.Home, ".local", "state", brand.Name, "sessions", id)
	if err := os.MkdirAll(sessDir, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	m := host.Manifest{
		Schema: 1, ID: id, Name: "warn-sec", Agent: host.AgentInfo{Kind: "claude"}, Cwd: "/work/app",
		CreatedAt: now.Add(-time.Minute),
		Status:    host.Status{State: host.StateStopped, Since: now.Add(-10 * time.Second)},
		Secrets:   []string{"BROKEN_KEY"},
	}
	mb, _ := json.Marshal(m)
	if err := os.WriteFile(filepath.Join(sessDir, "manifest.json"), mb, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sessDir, "setup.log"), []byte(now.Format(time.RFC3339)+" hello logs\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgDir := os.Getenv("XDG_CONFIG_HOME")
	cfgPath := filepath.Join(cfgDir, brand.Name, "config.toml")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte("[secrets]\nBROKEN_KEY = \"exit 1\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Text mode emits human-readable warning on stderr.
	var textOut, textErr bytes.Buffer
	cmd := Root()
	cmd.SetOut(&textOut)
	cmd.SetErr(&textErr)
	cmd.SetArgs([]string{"logs", "box/warn-sec"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("logs text: %v (stderr=%q)", err, textErr.String())
	}
	if !strings.Contains(textErr.String(), "Warning:") || !strings.Contains(textErr.String(), "BROKEN_KEY") {
		t.Fatalf("text stderr = %q, want Warning mentioning BROKEN_KEY", textErr.String())
	}

	// --json mode emits a valid schema.WarningLine JSON object on stderr.
	var jsonOut, jsonErr bytes.Buffer
	jcmd := Root()
	jcmd.SetOut(&jsonOut)
	jcmd.SetErr(&jsonErr)
	jcmd.SetArgs([]string{"logs", "box/warn-sec", "--json"})
	if err := jcmd.Execute(); err != nil {
		t.Fatalf("logs --json: %v (stderr=%q)", err, jsonErr.String())
	}
	errLines := strings.Split(strings.TrimSpace(jsonErr.String()), "\n")
	if len(errLines) != 1 {
		t.Fatalf("logs --json stderr lines = %q, want 1 JSON warning line", jsonErr.String())
	}
	var wl schema.WarningLine
	if err := json.Unmarshal([]byte(errLines[0]), &wl); err != nil {
		t.Fatalf("logs --json stderr not valid JSON WarningLine: %v (%q)", err, errLines[0])
	}
	if wl.V != schema.Version || wl.Warning.Code != "secret_redaction_incomplete" || !strings.Contains(wl.Warning.Message, "BROKEN_KEY") {
		t.Fatalf("logs --json warning = %+v, want code=secret_redaction_incomplete mentioning BROKEN_KEY", wl)
	}
}
