//go:build linux

package supervisor_test

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/egress"
)

// TestLiveHostAModelBudgetRealAgents verifies on a real Linux host (host-a) that
// real Claude Code and real Codex make EXACTLY ONE request when model_budget is
// reached (zero retries against the 429 refusal) and count tokens on turn 1.
// Opt-in via <BRAND>_LIVE_HOST_TEST=1 and <BRAND>_LIVE_AGENT_BIN_DIR.
func TestLiveHostAModelBudgetRealAgents(t *testing.T) {
	if os.Getenv(brand.Env("LIVE_HOST_TEST")) != "1" {
		t.Skip("set " + brand.Env("LIVE_HOST_TEST") + "=1 to run live real-agent model budget test on host-a")
	}
	binDir := os.Getenv(brand.Env("LIVE_AGENT_BIN_DIR"))
	if binDir == "" {
		home, _ := os.UserHomeDir()
		binDir = filepath.Join(home, ".local", "bin")
	}

	runAgentCase := func(t *testing.T, name, agentBin, routeSlug, upstreamHost string, runTurn func(t *testing.T, gwBaseURL, workDir string) (int, string)) {
		t.Helper()
		fullBin := filepath.Join(binDir, agentBin)
		if _, err := os.Stat(fullBin); err != nil {
			t.Skipf("%s not found at %s", agentBin, fullBin)
		}

		var upstreamHits atomic.Int32
		upSrv, pool := startMockVerifiedUpstream(t, func(w http.ResponseWriter, r *http.Request) {
			upstreamHits.Add(1)
			if r.URL.Path == "/v1/messages" {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w,
					"event: message_start\n"+
						`data: {"type":"message_start","message":{"id":"msg_live_1","type":"message","role":"assistant","content":[],"model":"claude-sonnet-4-6","stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":100,"output_tokens":1}}}`+"\n\n"+
						"event: content_block_start\n"+
						`data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`+"\n\n"+
						"event: content_block_delta\n"+
						`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"BUDGET_TURN1_OK"}}`+"\n\n"+
						"event: content_block_stop\n"+
						`data: {"type":"content_block_stop","index":0}`+"\n\n"+
						"event: message_delta\n"+
						`data: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":50}}`+"\n\n"+
						"event: message_stop\n"+
						`data: {"type":"message_stop"}`+"\n\n")
				return
			}
			if r.URL.Path == "/v1/responses" {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w,
					"event: response.created\n"+
						`data: {"type":"response.created","response":{"id":"resp_live_1","object":"response","status":"in_progress","model":"gpt-5","output":[]}}`+"\n\n"+
						"event: response.output_item.added\n"+
						`data: {"type":"response.output_item.added","output_index":0,"item":{"id":"msg_1","type":"message","status":"in_progress","role":"assistant","content":[]}}`+"\n\n"+
						"event: response.output_text.delta\n"+
						`data: {"type":"response.output_text.delta","item_id":"msg_1","output_index":0,"content_index":0,"delta":"BUDGET_TURN1_OK"}`+"\n\n"+
						"event: response.output_item.done\n"+
						`data: {"type":"response.output_item.done","output_index":0,"item":{"id":"msg_1","type":"message","status":"completed","role":"assistant","content":[{"type":"output_text","text":"BUDGET_TURN1_OK","annotations":[]}]}}`+"\n\n"+
						"event: response.completed\n"+
						`data: {"type":"response.completed","response":{"id":"resp_live_1","object":"response","status":"completed","model":"gpt-5","output":[{"id":"msg_1","type":"message","status":"completed","role":"assistant","content":[{"type":"output_text","text":"BUDGET_TURN1_OK","annotations":[]}]}],"usage":{"input_tokens":100,"output_tokens":50,"total_tokens":150}}}`+"\n\n")
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}, upstreamHost)

		ap, err := egress.NewAddressPolicyWithHosts(nil)
		if err != nil {
			t.Fatal(err)
		}
		fakePub := netip.AddrFrom4([4]byte{93, 184, 216, 34})
		res := staticResolver{ips: map[string][]netip.Addr{upstreamHost: {fakePub}}}
		dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upSrv.Listener.Addr().String())
		}
		eng, err := egress.NewEngine(egress.Config{
			Session: "host-a/" + name,
			Agent:   agentBin,
			Sandbox: egress.SandboxConfig{Preset: egress.PresetBalanced},
			Network: egress.NetworkConfig{ModelBudget: 100},
		})
		if err != nil {
			t.Fatal(err)
		}
		secrets := egress.NewSecretStore()
		header, format := "x-api-key", "{value}"
		if routeSlug == "openai" {
			header, format = "Authorization", "Bearer {value}"
		}
		if err := secrets.Arm([]egress.BoundCredential{
			{Route: routeSlug, Name: "TEST_KEY", Header: header, Format: format, Value: api.Secret("real-test-key")},
		}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(secrets.Close)

		var (
			auditMu      sync.Mutex
			budgetDenied int
		)
		srv, err := egress.NewServer(egress.ServerOptions{
			Engine:     eng,
			Addrs:      ap,
			Dialer:     &egress.SafeDialer{Addrs: ap, Resolver: res, Dial: dial},
			Secrets:    secrets,
			GatewayTLS: &tls.Config{RootCAs: pool},
			Audit: func(ev egress.AuditEvent) {
				if ev.Rule == "model_budget" && ev.Status == http.StatusTooManyRequests {
					auditMu.Lock()
					budgetDenied++
					auditMu.Unlock()
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		gwSrv := httptest.NewServer(srv)
		t.Cleanup(gwSrv.Close)

		workDir := t.TempDir()
		// Turn 1: succeeds under budget (0 < 100) and reports 150 tokens (crossing 100).
		rc1, out1 := runTurn(t, gwSrv.URL, workDir)
		t.Logf("%s turn 1: rc=%d out=%q", name, rc1, strings.TrimSpace(out1))
		if rc1 != 0 || !strings.Contains(out1, "BUDGET_TURN1_OK") {
			t.Fatalf("%s turn 1 failed: rc=%d out=%s", name, rc1, out1)
		}
		snap := srv.Usage.SnapshotWithBudget(eng.ModelBudget())
		if snap.Total.TotalTokens < 150 {
			t.Fatalf("%s usage after turn 1 = %+v, want >= 150", name, snap)
		}
		hitsAfterTurn1 := upstreamHits.Load()

		// Turn 2: budget already reached -> agent must make EXACTLY ONE model request and stop without retry!
		rc2, out2 := runTurn(t, gwSrv.URL, workDir)
		t.Logf("%s turn 2 (over budget): rc=%d out=%q", name, rc2, strings.TrimSpace(out2))
		if upstreamHits.Load() != hitsAfterTurn1 {
			t.Errorf("%s turn 2 reached upstream (%d -> %d)", name, hitsAfterTurn1, upstreamHits.Load())
		}
		auditMu.Lock()
		denied := budgetDenied
		auditMu.Unlock()
		if denied != 1 {
			t.Errorf("%s turn 2 made %d refused model requests, want EXACTLY 1 (zero retries!)", name, denied)
		}
	}

	t.Run("real_claude", func(t *testing.T) {
		runAgentCase(t, "real-claude", "claude", "anthropic", "api.anthropic.com", func(t *testing.T, gwURL, workDir string) (int, string) {
			t.Helper()
			homeDir := t.TempDir()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, filepath.Join(binDir, "claude"), "-p", "reply ok", "--output-format", "text", "--no-session-persistence")
			cmd.Dir = workDir
			cmd.Env = []string{
				"HOME=" + homeDir,
				"PATH=" + binDir + ":/usr/local/bin:/usr/bin:/bin",
				"ANTHROPIC_BASE_URL=" + gwURL + "/gw/anthropic",
				"ANTHROPIC_API_KEY=placeholder-not-real",
				"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
			}
			out, err := cmd.CombinedOutput()
			if err != nil {
				var ee *exec.ExitError
				if ok := errors.As(err, &ee); ok {
					return ee.ExitCode(), string(out)
				}
				return 1, string(out) + " " + err.Error()
			}
			return 0, string(out)
		})
	})

	t.Run("real_codex", func(t *testing.T) {
		runAgentCase(t, "real-codex", "codex", "openai", "api.openai.com", func(t *testing.T, gwURL, workDir string) (int, string) {
			t.Helper()
			homeDir := t.TempDir()
			codexDir := filepath.Join(homeDir, ".codex")
			if err := os.MkdirAll(codexDir, 0o700); err != nil {
				t.Fatal(err)
			}
			cfg := fmt.Sprintf("model_provider = \"gateway\"\n\n[model_providers.gateway]\nname = \"gateway\"\nbase_url = %q\nenv_key = \"OPENAI_API_KEY\"\nwire_api = \"responses\"\nsupports_websockets = false\n", gwURL+"/gw/openai/v1")
			if err := os.WriteFile(filepath.Join(codexDir, "config.toml"), []byte(cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, filepath.Join(binDir, "codex"), "exec", "--skip-git-repo-check", "reply ok")
			cmd.Dir = workDir
			cmd.Env = []string{
				"HOME=" + homeDir,
				"CODEX_HOME=" + codexDir,
				"PATH=" + binDir + ":/usr/local/bin:/usr/bin:/bin",
				"OPENAI_API_KEY=placeholder-not-real",
			}
			out, err := cmd.CombinedOutput()
			if err != nil {
				var ee *exec.ExitError
				if ok := errors.As(err, &ee); ok {
					return ee.ExitCode(), string(out)
				}
				return 1, string(out) + " " + err.Error()
			}
			return 0, string(out)
		})
	})
}
