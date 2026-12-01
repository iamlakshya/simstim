//go:build linux

package supervisor

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/wall/process"
)

// TestLiveHostABoundSecretsRealAgents runs real Claude Code and real Codex
// through the real supervisor + bubblewrap process wall + wall-init + egress
// gateway on a test host against a local verified-TLS mock upstream. Opt-in via
// brand.Env("LIVE_HOST_TEST")=1.
func TestLiveHostABoundSecretsRealAgents(t *testing.T) {
	if os.Getenv(brand.Env("LIVE_HOST_TEST")) != "1" {
		t.Skip("set " + brand.Env("LIVE_HOST_TEST") + "=1 to run live real-agent proof")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	probe := process.Driver{}.Probe(ctx)
	if !probe.OK {
		t.Fatalf("process wall unavailable: %s (%s)", probe.Reason, probe.Fix)
	}
	binDir := os.Getenv(brand.Env("LIVE_AGENT_BIN_DIR"))
	if binDir == "" {
		realHome, err := os.UserHomeDir()
		if err != nil {
			t.Fatal(err)
		}
		binDir = filepath.Join(realHome, ".local", "bin")
	}
	claudeBin := filepath.Join(binDir, "claude")
	codexBin := filepath.Join(binDir, "codex")
	for _, p := range []string{claudeBin, codexBin} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("required real agent binary missing at %s: %v", p, err)
		}
	}

	tmp := t.TempDir()
	helperBin := buildTestHelper(t, ctx, tmp)
	mock := startMockGatewayUpstream(t, []string{"api.anthropic.com", "api.openai.com"})

	runRealAgent := func(t *testing.T, id, agentKind, realBin, secretName, secretPrefix, route, header, format string, agentArgs []string, wantOut string) {
		t.Helper()
		subTmp := t.TempDir()
		t.Setenv("HOME", subTmp)
		t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
		t.Setenv("XDG_STATE_HOME", filepath.Join(subTmp, "state"))
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(subTmp, "cfg"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(subTmp, "data"))

		wsHost := filepath.Join(subTmp, "repo")
		if err := os.MkdirAll(wsHost, 0o700); err != nil {
			t.Fatal(err)
		}
		resolved, err := filepath.EvalSymlinks(realBin)
		if err != nil {
			t.Fatal(err)
		}
		img, _ := seedSupervisorTestImage(t, resolved)
		guestBin := "/opt/agents/bin/" + filepath.Base(realBin)
		realKey := randomHexSecret(t, secretPrefix)

		agentRow, _ := agents.Find(agentKind)
		shellCmd := fmt.Sprintf(
			`%s %s; rc=$?; echo "AGENT_RC=$rc"; env | grep -E '^(ANTHROPIC_|OPENAI_|CODEX_)' || true; `+
				`if [ -f /home/agent/.codex/config.toml ]; then echo "===CODEX_CFG==="; cat /home/agent/.codex/config.toml; fi; `+
				`python3 -c 'import os, glob
with open("/work/repo/sandbox-dump.bin", "wb") as out:
    for k, v in sorted(os.environ.items()):
        out.write((k + "=" + v + "\n").encode())
    for p in sorted(glob.glob("/proc/*/environ") + glob.glob("/proc/*/cmdline")):
        try:
            out.write(b"\n--- " + p.encode() + b" ---\n" + open(p, "rb").read())
        except Exception:
            pass
    for r in ("/home/agent", "/run"):
        for dp, _, fns in os.walk(r):
            for fn in sorted(fns):
                fp = os.path.join(dp, fn)
                try:
                    if os.path.isfile(fp):
                        out.write(b"\n--- " + fp.encode() + b" ---\n" + open(fp, "rb").read())
                except Exception:
                    pass
print("DUMP_OK=1")'; echo "LIVE_AGENT_DONE"; sleep 30`,
			guestBin, strings.Join(agentArgs, " "),
		)
		now := time.Now().UTC()
		m := &host.Manifest{
			Schema:    1,
			ID:        id,
			Name:      "live-" + agentKind,
			CreatedAt: now,
			Agent:     host.AgentInfo{Kind: agentKind, Argv: []string{"/bin/sh", "-c", shellCmd}},
			Cwd:       "/work/repo",
			Env: []string{
				"HOME=" + process.GuestHome,
				"USER=agent",
				"LOGNAME=agent",
				"LANG=C.UTF-8",
				"PATH=/opt/agents/bin:/usr/local/bin:/usr/bin:/bin",
				"TERM=xterm-256color",
				"HTTP_PROXY=" + process.GuestProxyURL,
				"HTTPS_PROXY=" + process.GuestProxyURL,
				"NO_PROXY=localhost,127.0.0.1,::1",
				"NODE_USE_ENV_PROXY=1",
			},
			Term:    host.TermInfo{Term: "xterm-256color", Cols: 120, Rows: 30},
			Run:     host.Runtime{Socket: paths.Socket(id), BootID: host.BootID()},
			Status:  host.Status{State: host.StateStarting, Since: now},
			Secrets: []string{secretName},
			Image:   img,
			Wall: &host.WallRecord{
				Level:          "process",
				Driver:         process.DriverName,
				Version:        probe.Version,
				Preset:         string(egress.PresetBalanced),
				WorkspaceHost:  wsHost,
				WorkspaceGuest: "/work/repo",
				StateDirs:      agentRow.StateDirs,
				ExtraRO:        []host.WallMount{{Source: resolved, Dest: guestBin, ReadOnly: true}},
				BoundSecrets: []api.SecretBind{{
					Name:   secretName,
					Hosts:  agentRow.Secrets[0].Hosts,
					Header: header,
					Format: format,
					Route:  route,
				}},
				At: now,
			},
		}
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}

		egClient := startInProcessEgressForMock(t, id, agentKind, egress.DefaultGatewayRoutes(agentKind), mock)
		sb := NewProcessSandbox(id, helperBin, m)
		supDone := make(chan error, 1)
		go func() {
			supDone <- runTestSupervisor(id, sb, Options{
				HeartbeatTimeout: 15 * time.Second,
				TickInterval:     200 * time.Millisecond,
				StopGrace:        3 * time.Second,
				Egress:           egClient,
			})
		}()

		deliverSecretsToSupervisor(t, id, map[string]api.Secret{secretName: api.Secret(realKey)})
		waitForSupervisorReady(t, id)
		out := waitForOutput(t, id, "LIVE_AGENT_DONE")
		t.Logf("%s live output:\n%s", agentKind, out)

		if !strings.Contains(out, "AGENT_RC=0") {
			t.Fatalf("%s exited non-zero:\n%s", agentKind, out)
		}
		if !strings.Contains(out, wantOut) {
			t.Fatalf("%s missing expected reply %q:\n%s", agentKind, wantOut, out)
		}
		if !strings.Contains(out, secretName+"="+guest.GatewayPlaceholder(secretName)) {
			t.Fatalf("%s missing placeholder env var:\n%s", agentKind, out)
		}
		if !strings.Contains(out, "DUMP_OK=1") {
			t.Fatalf("%s sandbox dump failed:\n%s", agentKind, out)
		}
		if strings.Contains(out, realKey) {
			t.Fatalf("%s leaked real secret into output", agentKind)
		}
		dumpBytes, err := os.ReadFile(filepath.Join(wsHost, "sandbox-dump.bin"))
		if err != nil {
			t.Fatalf("%s read sandbox dump: %v", agentKind, err)
		}
		if bytes.Contains(dumpBytes, []byte(realKey)) {
			t.Fatalf("%s real key leaked into sandbox env, /proc, /home/agent or /run!", agentKind)
		}
		if !bytes.Contains(dumpBytes, []byte(guest.GatewayPlaceholder(secretName))) {
			t.Fatalf("%s sandbox dump missing placeholder", agentKind)
		}

		wantHeaderVal := strings.ReplaceAll(format, "{value}", realKey)
		var matched bool
		for _, req := range mock.requests() {
			if req.Header.Get(header) == wantHeaderVal {
				matched = true
			}
		}
		if !matched {
			t.Fatalf("%s mock upstream never saw real %s header", agentKind, header)
		}
		assertNoSecretOnDisk(t, realKey, paths.SessionDir(id), paths.RuntimeDir())

		_, _ = host.HolderRequest(id, "kill", nil, 3*time.Second)
		<-supDone
	}

	t.Run("real_claude", func(t *testing.T) {
		runRealAgent(
			t, "lvcl26a1", "claude", claudeBin,
			"ANTHROPIC_API_KEY", "sk-ant-api03-LIVECLAUDE-", "anthropic", "X-Api-Key", "{value}",
			[]string{"--bare", "-p", "'Say hello'", "--output-format", "text", "--no-session-persistence"},
			"hello from mock anthropic gateway",
		)
	})

	t.Run("real_codex", func(t *testing.T) {
		runRealAgent(
			t, "lvcx26b2", "codex", codexBin,
			"OPENAI_API_KEY", "sk-proj-LIVECODEX-", "openai", "Authorization", "Bearer {value}",
			[]string{"exec", "--strict-config", "--skip-git-repo-check", "-m", "gpt-5", "'Say hello'"},
			"hello from mock openai gateway",
		)
	})
}
