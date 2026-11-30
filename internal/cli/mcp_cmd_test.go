package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestMCPCommandRejectsUnexpectedArgs(t *testing.T) {
	errText, code := lineErr(t, "mcp", "extra")
	if code != 2 || errText == "" {
		t.Fatalf("mcp extra: exit %d\n%s", code, errText)
	}
}

func TestMCPCommandEndToEnd(t *testing.T) {
	th := newTestHost(t)
	th.h.Install(client.HelperVersion(), "")

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var errBuf bytes.Buffer
	cmd := RootWithIO(&IOStreams{In: inR, Out: outW, ErrOut: &errBuf})
	cmd.SetArgs([]string{"mcp"})
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan error, 1)
	go func() {
		err := cmd.ExecuteContext(ctx)
		_ = outW.Close()
		done <- err
	}()

	cli := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "cli-mcp-test", Version: "1.0.0"}, nil)
	cs, err := cli.Connect(ctx, &sdkmcp.IOTransport{Reader: outR, Writer: inW}, nil)
	if err != nil {
		cancel()
		t.Fatalf("connect MCP client to cli mcp: %v", err)
	}
	t.Cleanup(func() {
		_ = cs.Close()
		cancel()
		select {
		case serr := <-done:
			if serr != nil {
				t.Errorf("mcp exited with error: %v", serr)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("mcp did not exit after stdin close")
		}
	})

	// 1. Discover tools, list hosts, check config.
	listed, err := cs.ListTools(ctx, nil)
	if err != nil || len(listed.Tools) != 9 {
		t.Fatalf("ListTools = %d tools (err=%v), want 9", len(listed.Tools), err)
	}
	res, err := cs.CallTool(ctx, &sdkmcp.CallToolParams{Name: "hosts_list"})
	if err != nil || res.IsError {
		t.Fatalf("hosts_list failed: err=%v res=%+v", err, res)
	}
	validateMCPOutput(t, res, "api_hosts")

	res, err = cs.CallTool(ctx, &sdkmcp.CallToolParams{Name: "config_check"})
	if err != nil || res.IsError {
		t.Fatalf("config_check failed: err=%v res=%+v", err, res)
	}
	validateMCPOutput(t, res, "config_check")

	// 2. sessions_start refuses wall="none" and refuses unwalled start on box (WallFloor=none).
	res, err = cs.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "sessions_start",
		Arguments: map[string]any{"host": "box", "wall": "none", "confirm": true},
	})
	if err != nil || !res.IsError {
		t.Fatalf("sessions_start wall=none: err=%v res=%+v", err, res)
	}
	if se := decodeMCPError(t, res); se.Code != "wall_widening_refused" || se.Exit != 5 {
		t.Fatalf("wall=none error = %+v", se)
	}

	res, err = cs.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "sessions_start",
		Arguments: map[string]any{"host": "box", "argv": []string{"/bin/sh"}, "confirm": true},
	})
	if err != nil || !res.IsError {
		t.Fatalf("sessions_start unwalled on none-floor host: err=%v res=%+v", err, res)
	}
	if se := decodeMCPError(t, res); se.Code != "wall_floor" || se.Exit != 5 {
		t.Fatalf("unwalled error = %+v, want wall_floor/5", se)
	}

	// 3. Start a real session via test helper, then exercise list, show, send,
	//    peek, events and stop through MCP.
	sessID := newSession(t, "mcp-shell", "/bin/sh")
	addr := "box/" + sessID

	res, err = cs.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "sessions_list",
		Arguments: map[string]any{"host": "box"},
	})
	if err != nil || res.IsError {
		t.Fatalf("sessions_list: err=%v res=%+v", err, res)
	}
	validateMCPOutput(t, res, "api_sessions")

	res, err = cs.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "sessions_show",
		Arguments: map[string]any{"session": addr},
	})
	if err != nil || res.IsError {
		t.Fatalf("sessions_show: err=%v res=%+v", err, res)
	}
	validateMCPOutput(t, res, "session")

	// Unconfirmed send fails with needs_answer; confirmed send types into the shell.
	res, err = cs.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "sessions_send",
		Arguments: map[string]any{"session": addr, "text": "echo MCP_CLI_PROOF"},
	})
	if err != nil || !res.IsError {
		t.Fatalf("unconfirmed sessions_send: err=%v res=%+v", err, res)
	}
	if se := decodeMCPError(t, res); se.Code != "needs_answer" || se.Exit != 4 {
		t.Fatalf("unconfirmed sessions_send error = %+v", se)
	}

	res, err = cs.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "sessions_send",
		Arguments: map[string]any{"session": addr, "text": "echo MCP_CLI_PROOF", "confirm": addr},
	})
	if err != nil || res.IsError {
		t.Fatalf("confirmed sessions_send: err=%v res=%+v", err, res)
	}
	validateMCPOutput(t, res, "session")

	// Poll sessions_peek until rendered screen contains MCP_CLI_PROOF.
	var peeked schema.APISessionPeekResult
	found := false
	for range 25 {
		p, perr := cs.CallTool(ctx, &sdkmcp.CallToolParams{
			Name:      "sessions_peek",
			Arguments: map[string]any{"session": addr},
		})
		if perr != nil || p.IsError {
			t.Fatalf("sessions_peek: err=%v res=%+v", perr, p)
		}
		raw := validateMCPOutput(t, p, "api_session_peek")
		if err := json.Unmarshal(raw, &peeked); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.Join(peeked.Lines, "\n"), "MCP_CLI_PROOF") {
			found = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !found || !peeked.Untrusted {
		t.Fatalf("sessions_peek did not capture proof (untrusted=%v lines=%q)", peeked.Untrusted, peeked.Lines)
	}

	// Snapshot events_list.
	res, err = cs.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "events_list",
		Arguments: map[string]any{"session": addr},
	})
	if err != nil || res.IsError {
		t.Fatalf("events_list: err=%v res=%+v", err, res)
	}
	validateMCPOutput(t, res, "api_events_watch")

	// Unconfirmed stop fails; confirmed stop stops the session.
	res, err = cs.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "sessions_stop",
		Arguments: map[string]any{"session": addr},
	})
	if err != nil || !res.IsError {
		t.Fatalf("unconfirmed sessions_stop: err=%v res=%+v", err, res)
	}
	if se := decodeMCPError(t, res); se.Code != "needs_answer" || se.Exit != 4 {
		t.Fatalf("unconfirmed sessions_stop error = %+v", se)
	}

	res, err = cs.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "sessions_stop",
		Arguments: map[string]any{"session": addr, "confirm": addr},
	})
	if err != nil || res.IsError {
		t.Fatalf("confirmed sessions_stop: err=%v res=%+v", err, res)
	}
	validateMCPOutput(t, res, "session")

	// Stderr must remain completely empty (stdout purity + zero stray logs).
	if errBuf.Len() != 0 {
		t.Errorf("unexpected stderr from mcp: %q", errBuf.String())
	}
}

func validateMCPOutput(t *testing.T, res *sdkmcp.CallToolResult, schemaName string) []byte {
	t.Helper()
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatalf("marshal StructuredContent: %v", err)
	}
	if err := schema.Validate(schemaName, raw); err != nil {
		t.Fatalf("MCP %s output failed schema validation: %v\n%s", schemaName, err, raw)
	}
	return raw
}

func decodeMCPError(t *testing.T, res *sdkmcp.CallToolResult) schema.Error {
	t.Helper()
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatalf("marshal structured error: %v", err)
	}
	var se schema.Error
	if err := json.Unmarshal(raw, &se); err != nil {
		t.Fatalf("decode structured error: %v (%s)", err, raw)
	}
	return se
}
