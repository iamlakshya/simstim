package mcp_test

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	internalmcp "github.com/iamlakshya/simstim/internal/mcp"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestListToolsContractAndSecurityBoundaries(t *testing.T) {
	t.Parallel()
	srv := internalmcp.New(engine.New(engine.Deps{Store: newTestStore(t)}), "0.2.0-test")
	cs := connectInMemory(t, srv, nil)

	initRes := cs.InitializeResult()
	if initRes.ServerInfo == nil || initRes.ServerInfo.Name != brand.Name || initRes.ServerInfo.Version != "0.2.0-test" {
		t.Fatalf("unexpected server info: %+v", initRes.ServerInfo)
	}
	if !strings.Contains(strings.ToLower(initRes.Instructions), "untrusted") ||
		!strings.Contains(strings.ToLower(initRes.Instructions), "confirm") ||
		!strings.Contains(strings.ToLower(initRes.Instructions), "stdio") {
		t.Errorf("server instructions missing key warnings: %q", initRes.Instructions)
	}

	listed, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}

	metas := srv.Tools()
	if len(listed.Tools) != len(metas) || len(listed.Tools) != 9 {
		t.Fatalf("listed %d tools (meta %d), want 9", len(listed.Tools), len(metas))
	}
	byName := make(map[string]*sdkmcp.Tool, len(listed.Tools))
	for _, tool := range listed.Tools {
		byName[tool.Name] = tool
	}

	for _, meta := range metas {
		tool, ok := byName[meta.Name]
		if !ok {
			t.Errorf("missing tool %q in ListTools", meta.Name)
			continue
		}
		if tool.InputSchema == nil {
			t.Errorf("%s: missing InputSchema", meta.Name)
		}
		if tool.OutputSchema == nil {
			t.Errorf("%s: missing OutputSchema", meta.Name)
		} else {
			rawSchema, _ := json.Marshal(tool.OutputSchema)
			var doc map[string]any
			if err := json.Unmarshal(rawSchema, &doc); err != nil {
				t.Errorf("%s: invalid OutputSchema JSON: %v", meta.Name, err)
			}
			wantID := schema.SchemaID(meta.OutputSchemaName, schema.Version)
			if doc["$id"] != wantID {
				t.Errorf("%s: OutputSchema $id = %v, want %q", meta.Name, doc["$id"], wantID)
			}
		}
		if tool.Annotations == nil {
			t.Errorf("%s: missing Annotations", meta.Name)
		} else if tool.Annotations.ReadOnlyHint != meta.ReadOnly {
			t.Errorf("%s: ReadOnlyHint = %v, want %v", meta.Name, tool.Annotations.ReadOnlyHint, meta.ReadOnly)
		}
		if meta.UntrustedOutput && !strings.Contains(strings.ToLower(tool.Description), "untrusted") {
			t.Errorf("%s: agent-output tool description missing untrusted warning: %q", meta.Name, tool.Description)
		}
		if meta.RequiresConfirm && !strings.Contains(strings.ToLower(tool.Description), "confirm") {
			t.Errorf("%s: write tool description missing confirmation requirement: %q", meta.Name, tool.Description)
		}
	}

	forbiddenSubstrings := []string{"attach", "policy", "hold", "secret", "downgrade", "host_set", "hosts_set", "hosts_rm", "hosts_remove"}
	for _, tool := range listed.Tools {
		for _, bad := range forbiddenSubstrings {
			if strings.Contains(tool.Name, bad) {
				t.Errorf("forbidden tool exposed via MCP: %q (matched %q)", tool.Name, bad)
			}
		}
	}

	startTool := byName["sessions_start"]
	rawInput, _ := json.Marshal(startTool.InputSchema)
	var startInput struct {
		Properties map[string]any `json:"properties"`
	}
	if err := json.Unmarshal(rawInput, &startInput); err != nil {
		t.Fatalf("decode sessions_start input schema: %v", err)
	}
	for _, forbiddenArg := range []string{"downgrade", "allow", "preset", "profile", "secrets", "ssh_keys", "expose", "setup_script"} {
		if _, exists := startInput.Properties[forbiddenArg]; exists {
			t.Errorf("sessions_start exposes widening argument %q", forbiddenArg)
		}
	}

	sendTool := byName["sessions_send"]
	rawSendInput, _ := json.Marshal(sendTool.InputSchema)
	var sendInput struct {
		Properties map[string]struct {
			Description string `json:"description"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(rawSendInput, &sendInput); err != nil {
		t.Fatalf("decode sessions_send input schema: %v", err)
	}
	waitDesc := sendInput.Properties["wait"].Description
	for _, want := range []string{"idle", "needs_input", "ended", "running"} {
		if !strings.Contains(waitDesc, want) {
			t.Errorf("sessions_send wait description %q missing valid state %q", waitDesc, want)
		}
	}
	for _, bad := range []string{"working", "done", "failed"} {
		if strings.Contains(waitDesc, bad) {
			t.Errorf("sessions_send wait description %q advertises invalid state %q", waitDesc, bad)
		}
	}
}

func TestSchemaValidationErrorsReturnCanonicalStructuredError(t *testing.T) {
	t.Parallel()
	srv := internalmcp.New(engine.New(engine.Deps{Store: newTestStore(t)}), "0.2.0-test")
	cs := connectInMemory(t, srv, nil)
	ctx := context.Background()

	cases := []struct {
		name         string
		tool         string
		args         map[string]any
		wantContains string
	}{
		{
			name:         "missing required field",
			tool:         "sessions_show",
			args:         map[string]any{},
			wantContains: "session",
		},
		{
			name:         "wrong argument type",
			tool:         "sessions_peek",
			args:         map[string]any{"session": "box/abcd2345", "max_bytes": "ten"},
			wantContains: "max_bytes",
		},
		{
			name:         "unknown property",
			tool:         "hosts_list",
			args:         map[string]any{"unexpected": true},
			wantContains: "unexpected",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := cs.CallTool(ctx, &sdkmcp.CallToolParams{Name: tc.tool, Arguments: tc.args})
			if err != nil {
				t.Fatalf("CallTool(%s): protocol err %v", tc.tool, err)
			}
			se := decodeStructuredError(t, res)
			if se.Code != "invalid_argument" || se.Kind != "usage" || se.Exit != 2 {
				t.Errorf("%s error = %+v, want invalid_argument/usage/2", tc.name, se)
			}
			if !strings.Contains(se.Try, tc.tool) {
				t.Errorf("%s Try = %q, want mention of %q", tc.name, se.Try, tc.tool)
			}
			if !strings.Contains(se.Message, tc.wantContains) {
				t.Errorf("%s Message = %q, want mention of %q", tc.name, se.Message, tc.wantContains)
			}
		})
	}
}

func TestSaturationRejectsExcessCallsWithBusyError(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, client.Host{
		Name:      "box",
		SSH:       "box.internal",
		WallFloor: api.LevelProcess,
	})
	fc := &fakeConn{}
	entered := make(chan struct{}, internalmcp.MaxInFlight+4)
	release := make(chan struct{})
	var blockDial atomic.Bool
	blockDial.Store(true)

	eng := engine.New(engine.Deps{
		Store: store,
		Dial: func(ctx context.Context, _ client.Host, _ bool) (engine.SessionConn, error) {
			if blockDial.Load() {
				entered <- struct{}{}
				select {
				case <-release:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return fc, nil
		},
	})
	srv := internalmcp.New(eng, "0.2.0-test")
	cs := connectInMemory(t, srv, nil)
	ctx := context.Background()

	var wg sync.WaitGroup
	errs := make(chan error, internalmcp.MaxInFlight)
	for range internalmcp.MaxInFlight {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := cs.CallTool(ctx, &sdkmcp.CallToolParams{
				Name:      "sessions_list",
				Arguments: map[string]any{"host": "box"},
			})
			if err != nil {
				errs <- err
				return
			}
			if res.IsError {
				errs <- io.ErrUnexpectedEOF
			}
		}()
	}

	for range internalmcp.MaxInFlight {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			close(release)
			t.Fatal("timed out waiting for MaxInFlight handlers to saturate server")
		}
	}

	// Excess call must fail fast with a structured busy error rather than queueing.
	callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	excessRes, err := cs.CallTool(callCtx, &sdkmcp.CallToolParams{
		Name:      "hosts_list",
		Arguments: map[string]any{},
	})
	if err != nil {
		close(release)
		t.Fatalf("excess CallTool returned protocol error: %v", err)
	}
	se := decodeStructuredError(t, excessRes)
	if se.Code != "busy" || se.Kind != "failed" {
		close(release)
		t.Fatalf("excess CallTool error = %+v, want busy/failed", se)
	}

	blockDial.Store(false)
	close(release)
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Errorf("in-flight call failed: %v", e)
	}

	// Once slots drain, subsequent calls succeed.
	afterRes, err := cs.CallTool(ctx, &sdkmcp.CallToolParams{Name: "hosts_list"})
	if err != nil {
		t.Fatalf("hosts_list after drain: %v", err)
	}
	mustMarshalStructured(t, afterRes, "api_hosts")
}
