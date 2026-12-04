package host

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/redact"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
)

func TestDebugCollectScansBinaryWithoutAlertsAndFailsClosedOnCorruptPprof(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	runDir := testhome.TempDir(t, "rt")
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	// No alerts.toml exists, so alertSecrets() is empty.
	if err := os.MkdirAll(paths.DebugDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	// 1. Valid gzipped .pprof containing a recognisable GitHub token shape.
	var gzBuf bytes.Buffer
	zw := gzip.NewWriter(&gzBuf)
	_, _ = zw.Write([]byte("profile data ghp_1234567890abcdefghijklmnopqrstuvwxyz end"))
	_ = zw.Close()
	tokenProf := filepath.Join(paths.DebugDir(), "heap-20261201-000000.pprof")
	if err := os.WriteFile(tokenProf, gzBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	// 2. Corrupt (non-gzip) .pprof must fail closed.
	corruptProf := filepath.Join(paths.DebugDir(), "cpu-20261201-000000.pprof")
	if err := os.WriteFile(corruptProf, []byte("not-gzip-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 3. Clean gzipped .pprof without secrets must still be included.
	var cleanBuf bytes.Buffer
	cw := gzip.NewWriter(&cleanBuf)
	_, _ = cw.Write([]byte("ordinary stack frames only"))
	_ = cw.Close()
	cleanProf := filepath.Join(paths.DebugDir(), "goroutine-20261201-000000.pprof")
	if err := os.WriteFile(cleanProf, cleanBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	b := &bridge{log: slog.New(slog.DiscardHandler)}
	col, err := b.collect(context.Background(), api.DebugCollectArgs{})
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	got := map[string]bool{}
	for _, f := range col.Files {
		got[f.Path] = true
	}
	if got["host/bridge/heap-20261201-000000.pprof"] {
		t.Fatal("heap profile with token shape was included when alerts.toml is absent")
	}
	if got["host/bridge/cpu-20261201-000000.pprof"] {
		t.Fatal("corrupt .pprof was included instead of failing closed")
	}
	if !got["host/bridge/goroutine-20261201-000000.pprof"] {
		t.Fatalf("clean .pprof was unexpectedly excluded: %+v", col)
	}
}

func TestDebugCollectRedactsHostSubscriptionSecrets(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	runDir := testhome.TempDir(t, "rt")
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	opaqueTok := "opaque-sub-token-9876543210-secret"
	codexDir := filepath.Join(tmp, ".codex")
	if err := os.MkdirAll(codexDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(codexDir, "auth.json"), []byte(`{"tokens":{"access_token":"`+opaqueTok+`"}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	m := &Manifest{
		ID:    "subc2345",
		Agent: AgentInfo{Kind: "codex"},
		Cwd:   tmp,
		Wall: &WallRecord{
			Level:            api.LevelProcess,
			Driver:           "process",
			SubscriptionAuth: "host",
		},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.HolderLog(m.ID), []byte("2026-12-01T00:00:00Z INFO auth="+opaqueTok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	b := &bridge{log: slog.New(slog.DiscardHandler)}
	col, err := b.collect(context.Background(), api.DebugCollectArgs{IDs: []string{m.ID}})
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if len(col.Files) == 0 {
		t.Fatalf("expected collected files, got %+v", col)
	}
	chunk, err := b.readCollected(api.DebugReadArgs{Name: "host/sessions/" + m.ID + "/holder.log", Offset: 0})
	if err != nil {
		t.Fatalf("readCollected: %v", err)
	}
	if strings.Contains(string(chunk.Data), opaqueTok) {
		t.Fatalf("debug bundle leaked host subscription secret: %q", string(chunk.Data))
	}
}

func TestSessionLogsFailClosedOnSupervisorRedactionError(t *testing.T) {
	tmp := testhome.TempDir(t, "logred")
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	runDir := testhome.TempDir(t, "rt")
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	m := &Manifest{
		ID:    "redf2345",
		Agent: AgentInfo{Kind: "claude"},
		Cwd:   tmp,
		Wall:  &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.HolderLog(m.ID), []byte("2026-12-01T00:00:00Z INFO secret=RAW_SESSION_SECRET_VALUE\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	sock := paths.Socket(m.ID)
	if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				w := proto.NewWriter(c)
				for {
					f, err := proto.Read(r)
					if err != nil {
						return
					}
					switch f.Type {
					case proto.THello:
						_ = w.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Role: "supervisor"})
					case proto.TPing:
						_ = w.Write(proto.TPong, nil)
					case proto.TRequest:
						var req proto.Request
						_ = json.Unmarshal(f.Payload, &req)
						_ = w.WriteJSON(proto.TResponse, proto.Response{
							ID:    req.ID,
							Error: &proto.Error{Code: "internal", Message: "redactor unavailable"},
						})
					default:
					}
				}
			}(conn)
		}
	}()

	var out bytes.Buffer
	b := &bridge{w: proto.NewWriter(&out), log: slog.New(slog.DiscardHandler)}
	rawArgs, _ := json.Marshal(api.SessionLogsArgs{ID: m.ID})
	b.handleSessionLogs(proto.Request{ID: 1, Op: api.OpLogs, Args: rawArgs})

	f, err := proto.Read(bufio.NewReader(&out))
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	var resp proto.Response
	if err := json.Unmarshal(f.Payload, &resp); err != nil {
		t.Fatalf("unmarshal reply: %v", err)
	}
	if resp.OK || resp.Error == nil || resp.Error.Code != "redact_failed" {
		t.Fatalf("handleSessionLogs with failing supervisor redact = %+v, want redact_failed error", resp)
	}
	if strings.Contains(string(f.Payload), "RAW_SESSION_SECRET_VALUE") {
		t.Fatal("raw session secret leaked in response payload")
	}
}

func TestSessionLogsRedactSecretCrossing64KiBLineBoundary(t *testing.T) {
	secret := "SUPER_SECRET_CROSSING_BOUNDARY_123456"
	rules := redact.BuildRules([]string{secret}, redact.Placeholder)
	// Place secret so its prefix starts 12 bytes before maxSessionLogLineBytes.
	prefix := strings.Repeat("a", maxSessionLogLineBytes-12)
	line := []byte(prefix + secret + " tail\n")

	seq := 0
	src := sessionLogSource{name: api.LogSourceHolder, order: 0}
	rec, _, ok := decodeSessionLogLine(line, src, rules, time.Time{}, time.Time{}, time.Now().UTC(), &seq)
	if !ok {
		t.Fatal("decodeSessionLogLine returned ok=false")
	}
	entries := []api.SessionLogEntry{rec.entry}
	capSessionLogEntries(entries)
	if strings.Contains(entries[0].Message, "SUPER_SECRET") {
		t.Fatalf("secret prefix leaked across 64 KiB boundary: tail=%q", entries[0].Message[len(entries[0].Message)-40:])
	}
	if len(entries[0].Message) > maxSessionLogLineBytes {
		t.Fatalf("capped entry len = %d, want <= %d", len(entries[0].Message), maxSessionLogLineBytes)
	}

	// Lines over 1 MiB must be replaced with the safe omitted notice instead of leaking prefixes.
	huge := append([]byte(strings.Repeat("b", maxSessionLogRedactBytes-5)+secret), '\n')
	rec2, _, ok := decodeSessionLogLine(huge, src, rules, time.Time{}, time.Time{}, time.Now().UTC(), &seq)
	if !ok || rec2.entry.Message != oversizedLogLineNotice {
		t.Fatalf("oversized >1MiB line = (%+v, ok=%v), want notice %q", rec2.entry, ok, oversizedLogLineNotice)
	}
}

func TestAlertAndSubscriptionRedactionFailClosedAndRejectFIFO(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	// 1. Malformed alerts.toml must fail closed in alertSecrets and debug.collect.
	if err := os.MkdirAll(filepath.Dir(paths.AlertsConfig()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.AlertsConfig(), []byte("[[destination]\nbroken = [toml"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := alertSecrets(); err == nil {
		t.Fatal("alertSecrets() succeeded on malformed alerts.toml, want error")
	}
	b := &bridge{log: slog.New(slog.DiscardHandler)}
	if _, err := b.collect(context.Background(), api.DebugCollectArgs{}); err == nil {
		t.Fatal("collect() succeeded on malformed alerts.toml, want error")
	}

	// 2. FIFO configured as token_file must fail immediately without blocking.
	fifo := filepath.Join(tmp, "tok.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	cfg := "[[destination]]\ntype = \"ntfy\"\nurl = \"https://ntfy.example.com/topic\"\ntoken_file = \"" + fifo + "\"\n"
	if err := os.WriteFile(paths.AlertsConfig(), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := alertSecrets()
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("alertSecrets() accepted FIFO token_file, want error")
		}
	case <-time.After(time.Second):
		t.Fatal("alertSecrets() blocked on FIFO token_file")
	}
	_ = os.Remove(paths.AlertsConfig())

	// 3. Corrupt host subscription auth.json must fail closed instead of returning nil rules.
	codexDir := filepath.Join(tmp, ".codex")
	if err := os.MkdirAll(codexDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(codexDir, "auth.json"), []byte("{truncated"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &Manifest{
		ID:    "sube2345",
		Agent: AgentInfo{Kind: "codex"},
		Wall:  &WallRecord{Level: api.LevelProcess, Driver: "process", SubscriptionAuth: "host"},
	}
	if _, err := hostSubscriptionSecrets(m); err == nil {
		t.Fatal("hostSubscriptionSecrets() succeeded on corrupt auth.json, want error")
	}
}

func TestReadPartEnforcesCollectMaxAndCollectClearsSecrets(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	// Sparse file larger than collectMax must fail closed in both holdsSecret and readPart.
	big := filepath.Join(tmp, "big.trace")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(collectMax + 4096); err != nil {
		_ = f.Close()
		t.Skipf("truncate sparse file failed: %v", err)
	}
	_ = f.Close()
	if !holdsSecret(big, nil) {
		t.Fatal("holdsSecret() returned false on file exceeding collectMax, want true (fail closed)")
	}
	if _, _, err := readPart(collected{path: big}, 0); err == nil {
		t.Fatal("readPart() succeeded on file exceeding collectMax, want error")
	}
	if _, _, err := readPart(collected{path: big}, collectMax+1); err == nil {
		t.Fatal("readPart() accepted offset > collectMax, want error")
	}

	// clearBundle must zero secret needle bytes.
	needle := []byte("sensitive-bundle-secret-value")
	b := &bridge{log: slog.New(slog.DiscardHandler)}
	b.bun.secrets = []redact.Rule{{Needle: needle, With: []byte("(hidden)")}}
	b.clearBundle()
	for i, c := range needle {
		if c != 0 {
			t.Fatalf("clearBundle did not zero secret byte %d (%q)", i, c)
		}
	}

	// Cancelled ctx must abort collect immediately.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := b.collect(cctx, api.DebugCollectArgs{}); err == nil {
		t.Fatal("collect(canceled) succeeded, want error")
	}
}

func TestJournalCancelKillsDescendantHoldingStdout(t *testing.T) {
	binDir := t.TempDir()
	stub := filepath.Join(binDir, "journalctl")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\n(sleep 10) &\nsleep 10\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := journal(ctx, time.Now())
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("journal(timeout) returned nil, want error")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("journal(timeout) took %v (> 2s), descendant held stdout open", elapsed)
	}
}
