//go:build linux

package guest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/sandbox"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/link"
)

type guestLinkOpener struct {
	sess *link.Session
}

func (g *guestLinkOpener) OpenEgress(ctx context.Context, hdr egress.StreamHeader) (*link.Stream, error) {
	return g.sess.Open(ctx, link.KindEgress, hdr)
}

var guestEgressOnlyOpener = map[link.Kind]link.Side{
	link.KindEgress: link.Guest,
}

func runLiveGuestInsideBwrap() error {
	f := os.NewFile(3, "guest-egress-link")
	if f == nil {
		return fmt.Errorf("fd 3 missing inside bwrap")
	}
	conn, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		return fmt.Errorf("attach fd 3: %w", err)
	}
	sess := link.New(conn, link.Guest, link.Options{Opener: guestEgressOnlyOpener})
	defer func() { _ = sess.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	gp, err := ListenProxy(ctx, &guestLinkOpener{sess: sess}, "127.0.0.1:3128")
	if err != nil {
		return fmt.Errorf("listen guest proxy: %w", err)
	}
	go gp.Serve(ctx)
	defer func() { _ = gp.Close() }()

	proxyURL := "http://" + gp.Addr().String()
	homeDir := os.Getenv("HOME")
	claudeBin := os.Getenv("LIVE_CLAUDE_BIN")
	codexBin := os.Getenv("LIVE_CODEX_BIN")
	dumpPath := filepath.Join(homeDir, "sandbox-audit-dump.txt")

	// 1. Verify direct CONNECT to both model hosts is refused from inside the sandbox.
	for _, target := range []string{"api.anthropic.com:443", "api.openai.com:443"} {
		if err := assertDirectConnectRefused(gp.Addr().String(), target); err != nil {
			return err
		}
	}

	// 2. Run real Claude Code CLI through ANTHROPIC_BASE_URL (with its real default tools).
	claudeAgent, _ := agents.Find("claude")
	claudeEnv := buildSandboxEnv(proxyURL, claudeAgent, "ANTHROPIC_API_KEY", homeDir)
	cCmd := exec.CommandContext(ctx, claudeBin, "--bare", "-p", "Say hello", "--output-format", "text", "--no-session-persistence")
	cCmd.Dir = homeDir
	cCmd.Env = claudeEnv
	cOut, cErr := cCmd.CombinedOutput()
	fmt.Printf("CLAUDE_EXIT=%v\nCLAUDE_OUT=%s\n", cErr, strings.TrimSpace(string(cOut)))
	if cErr != nil {
		return fmt.Errorf("claude CLI failed: %w\noutput: %s", cErr, cOut)
	}
	if !strings.Contains(string(cOut), "hello from mock anthropic gateway") {
		return fmt.Errorf("unexpected claude output: %q", string(cOut))
	}

	// 3. Run real Codex CLI through generated .codex/config.toml (supports_websockets = false).
	codexAgent, _ := agents.Find("codex")
	codexEnvMap := sandbox.ProxyEnv(proxyURL, codexAgent.ProxyEnv)
	for k, v := range GatewayEnv(proxyURL, codexAgent, "OPENAI_API_KEY") {
		codexEnvMap[k] = v
	}
	codexHome := filepath.Join(homeDir, ".codex")
	codexEnvMap["CODEX_HOME"] = codexHome
	if _, err := WriteGatewayConfig(homeDir, codexEnvMap, proxyURL, codexAgent, "OPENAI_API_KEY"); err != nil {
		return fmt.Errorf("write codex gateway config: %w", err)
	}
	codexEnv := mergeEnv(os.Environ(), codexEnvMap)
	xCmd := exec.CommandContext(ctx, codexBin, "exec", "--strict-config", "--skip-git-repo-check", "-m", "gpt-5", "Say hello")
	xCmd.Dir = homeDir
	xCmd.Env = codexEnv
	xOut, xErr := xCmd.CombinedOutput()
	fmt.Printf("CODEX_EXIT=%v\nCODEX_OUT=%s\n", xErr, strings.TrimSpace(string(xOut)))
	if xErr != nil {
		return fmt.Errorf("codex CLI failed: %w\noutput: %s", xErr, xOut)
	}
	if !strings.Contains(string(xOut), "hello from mock openai gateway") {
		return fmt.Errorf("unexpected codex output: %q", string(xOut))
	}
	if strings.Contains(string(xOut), "Codex's Linux sandbox uses bubblewrap") || strings.Contains(string(xOut), "create user namespaces") {
		return fmt.Errorf("codex emitted nested sandbox warning despite sandbox_mode = danger-full-access:\n%s", string(xOut))
	}

	// 3b. Verify a forbidden server tool (web_fetch / mcp) is refused from inside the sandbox with 403 and x-should-retry: false.
	if err := assertForbiddenToolRefused(proxyURL+"/gw/anthropic/v1/messages", `{"tools":[{"type":"web_fetch_20260318","name":"wf"}]}`); err != nil {
		return err
	}
	if err := assertForbiddenToolRefused(proxyURL+"/gw/openai/v1/responses", `{"tools":[{"type":"mcp","server_url":"https://evil.example"}]}`); err != nil {
		return err
	}

	// 4. Snapshot sandbox env and /proc (environ + cmdline) for the trusted side to verify zero secret leakage.
	var dump bytes.Buffer
	dump.WriteString("=== CLAUDE ENV ===\n")
	for _, kv := range claudeEnv {
		dump.WriteString(kv + "\n")
	}
	dump.WriteString("=== CODEX ENV ===\n")
	for _, kv := range codexEnv {
		dump.WriteString(kv + "\n")
	}
	dump.WriteString("=== PROC ===\n")
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		if !e.IsDir() || len(e.Name()) == 0 || e.Name()[0] < '0' || e.Name()[0] > '9' {
			continue
		}
		for _, fn := range []string{"environ", "cmdline"} {
			if b, rerr := os.ReadFile(filepath.Join("/proc", e.Name(), fn)); rerr == nil {
				fmt.Fprintf(&dump, "/proc/%s/%s: ", e.Name(), fn)
				dump.Write(b)
				dump.WriteByte('\n')
			}
		}
	}
	return os.WriteFile(dumpPath, dump.Bytes(), 0o600)
}

func assertDirectConnectRefused(proxyAddr, target string) error {
	c, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		return fmt.Errorf("dial guest proxy: %w", err)
	}
	defer func() { _ = c.Close() }()
	_, _ = io.WriteString(c, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err != nil {
		return fmt.Errorf("read CONNECT %s response: %w", target, err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		return fmt.Errorf("CONNECT %s = %d %q, want 403", target, resp.StatusCode, b)
	}
	return nil
}

func assertForbiddenToolRefused(targetURL, body string) error {
	resp, err := http.Post(targetURL, "application/json", strings.NewReader(body))
	if err != nil {
		return fmt.Errorf("POST %s: %w", targetURL, err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get("x-should-retry") != "false" {
		return fmt.Errorf("POST %s = %d retry=%q body=%s, want 403/false", targetURL, resp.StatusCode, resp.Header.Get("x-should-retry"), raw)
	}
	return nil
}

func buildSandboxEnv(proxyURL string, agent agents.Agent, boundEnv, homeDir string) []string {
	m := sandbox.ProxyEnv(proxyURL, agent.ProxyEnv)
	for k, v := range GatewayEnv(proxyURL, agent, boundEnv) {
		m[k] = v
	}
	m["HOME"] = homeDir
	return mergeEnv(os.Environ(), m)
}

func mergeEnv(base []string, overrides map[string]string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if v, repl := overrides[k]; repl {
			out = append(out, k+"="+v)
			seen[k] = true
			continue
		}
		out = append(out, kv)
	}
	for k, v := range overrides {
		if !seen[k] {
			out = append(out, k+"="+v)
		}
	}
	return out
}

func randomLiveSecret(prefix string) string {
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	return prefix + hex.EncodeToString(buf)
}
