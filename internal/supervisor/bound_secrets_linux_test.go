//go:build linux

package supervisor

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/wall/process"
)

func TestSupervisorProcessWallBoundSecretsEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	probe := process.Driver{}.Probe(ctx)
	if !probe.OK {
		t.Skipf("process wall unavailable: %s", probe.Reason)
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 required for guest HTTP probe")
	}

	tmp := t.TempDir()
	helperBin := buildTestHelper(t, ctx, tmp)
	mock := startMockGatewayUpstream(t, []string{"api.anthropic.com", "api.openai.com", "api.acme.test"})

	t.Run("claude_gateway_and_bound_secret", func(t *testing.T) {
		subTmp := t.TempDir()
		t.Setenv("HOME", subTmp)
		t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
		t.Setenv("XDG_STATE_HOME", filepath.Join(subTmp, "state"))
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(subTmp, "cfg"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(subTmp, "data"))
		img, _ := seedSupervisorTestImage(t)

		wsHost := filepath.Join(subTmp, "repo")
		if err := os.MkdirAll(wsHost, 0o700); err != nil {
			t.Fatal(err)
		}
		realKey := randomHexSecret(t, "sk-ant-api03-TESTREAL-")
		id := "bscl01ab"
		now := time.Now().UTC()

		pyScript := `import os, socket, urllib.request, json, glob
print("BASE=" + os.environ.get("ANTHROPIC_BASE_URL", ""))
print("KEY=" + os.environ.get("ANTHROPIC_API_KEY", ""))
# Direct CONNECT to api.anthropic.com must be 403.
s = socket.create_connection(("127.0.0.1", 3128), timeout=5)
s.sendall(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")
first = s.recv(512).decode("utf-8", "replace").splitlines()[0]
s.close()
print("DIRECT=" + first)
# Call gateway with the placeholder key; egress injects the real key.
req = urllib.request.Request(
    os.environ["ANTHROPIC_BASE_URL"] + "/v1/messages",
    data=json.dumps({"model": "claude-opus-5-5", "messages": [{"role": "user", "content": "hi"}]}).encode(),
    headers={"Content-Type": "application/json", "x-api-key": os.environ["ANTHROPIC_API_KEY"]},
)
with urllib.request.urlopen(req, timeout=10) as resp:
    print("GW_STATUS=" + str(resp.status))
    print("GW_BODY=" + resp.read().decode())
# Snapshot sandbox env, /proc/*/environ, /proc/*/cmdline, /home/agent and /run for trusted-side scan.
with open("/work/repo/sandbox-dump.bin", "wb") as out:
    for k, v in sorted(os.environ.items()):
        out.write((k + "=" + v + "\n").encode())
    for p in sorted(glob.glob("/proc/*/environ") + glob.glob("/proc/*/cmdline")):
        try:
            out.write(b"\n--- " + p.encode() + b" ---\n")
            out.write(open(p, "rb").read())
        except Exception:
            pass
    for root in ("/home/agent", "/run"):
        for dp, _, fns in os.walk(root):
            for fn in sorted(fns):
                fp = os.path.join(dp, fn)
                try:
                    if os.path.isfile(fp):
                        out.write(b"\n--- " + fp.encode() + b" ---\n")
                        out.write(open(fp, "rb").read())
                except Exception:
                    pass
print("DUMP_OK=1")
print("CLAUDE_DONE")
`
		m := &host.Manifest{
			Schema:    1,
			ID:        id,
			Name:      "claude-bound",
			CreatedAt: now,
			Agent:     host.AgentInfo{Kind: "claude", Argv: []string{"python3", "-c", pyScript}},
			Cwd:       "/work/repo",
			Env: []string{
				"HOME=" + process.GuestHome,
				"USER=agent",
				"LOGNAME=agent",
				"LANG=C.UTF-8",
				"PATH=/usr/local/bin:/usr/bin:/bin",
				"TERM=xterm-256color",
				"HTTP_PROXY=" + process.GuestProxyURL,
				"HTTPS_PROXY=" + process.GuestProxyURL,
				"NO_PROXY=localhost,127.0.0.1,::1",
			},
			Term:    host.TermInfo{Term: "xterm-256color", Cols: 120, Rows: 30},
			Run:     host.Runtime{Socket: paths.Socket(id), BootID: host.BootID()},
			Status:  host.Status{State: host.StateStarting, Since: now},
			Secrets: []string{"ANTHROPIC_API_KEY"},
			Image:   img,
			Wall: &host.WallRecord{
				Level:          "process",
				Driver:         process.DriverName,
				Version:        probe.Version,
				Preset:         string(egress.PresetBalanced),
				WorkspaceHost:  wsHost,
				WorkspaceGuest: "/work/repo",
				StateDirs:      []string{".claude/projects"},
				BoundSecrets: []api.SecretBind{{
					Name:   "ANTHROPIC_API_KEY",
					Hosts:  []string{"api.anthropic.com"},
					Header: "x-api-key",
					Format: "{value}",
					Route:  "anthropic",
				}},
				At: now,
			},
		}
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}

		egClient := startInProcessEgressForMock(t, id, "claude", egress.DefaultGatewayRoutes("claude"), mock)
		sb := NewProcessSandbox(id, helperBin, m)
		supDone := make(chan error, 1)
		go func() {
			supDone <- runTestSupervisor(id, sb, Options{
				HeartbeatTimeout: 10 * time.Second,
				TickInterval:     200 * time.Millisecond,
				StopGrace:        3 * time.Second,
				Egress:           egClient,
			})
		}()

		deliverSecretsToSupervisor(t, id, map[string]api.Secret{"ANTHROPIC_API_KEY": api.Secret(realKey)})
		waitForSupervisorReady(t, id)
		out := waitForOutput(t, id, "CLAUDE_DONE")

		wantPlaceholder := guest.GatewayPlaceholder("ANTHROPIC_API_KEY")
		for _, expect := range []string{
			"BASE=http://127.0.0.1:3128/gw/anthropic",
			"KEY=" + wantPlaceholder,
			"DIRECT=HTTP/1.1 403 Forbidden",
			"GW_STATUS=200",
			"hello from mock anthropic gateway",
			"DUMP_OK=1",
		} {
			if !strings.Contains(out, expect) {
				t.Errorf("claude output missing %q:\n%s", expect, out)
			}
		}
		if strings.Contains(out, realKey) {
			t.Fatalf("real key leaked into sandbox terminal output!")
		}
		dumpBytes, err := os.ReadFile(filepath.Join(wsHost, "sandbox-dump.bin"))
		if err != nil {
			t.Fatalf("read sandbox dump: %v", err)
		}
		if bytes.Contains(dumpBytes, []byte(realKey)) {
			t.Fatalf("real key leaked into sandbox env, /proc, /home/agent or /run!")
		}
		if !bytes.Contains(dumpBytes, []byte(wantPlaceholder)) {
			t.Fatalf("sandbox dump missing placeholder %q", wantPlaceholder)
		}

		var gotReal bool
		for _, req := range mock.requests() {
			if req.Path == "/v1/messages" && req.Header.Get("X-Api-Key") == realKey {
				gotReal = true
			}
		}
		if !gotReal {
			t.Fatalf("mock upstream never received real x-api-key; saw %+v", mock.requests())
		}
		assertNoSecretOnDisk(t, realKey, paths.SessionDir(id), paths.RuntimeDir(), filepath.Join(subTmp, "state"), filepath.Join(subTmp, "data"))

		_, _ = host.HolderRequest(id, "kill", nil, 3*time.Second)
		<-supDone
	})

	t.Run("codex_gateway_config_and_bound_secret", func(t *testing.T) {
		subTmp := t.TempDir()
		t.Setenv("HOME", subTmp)
		t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
		t.Setenv("XDG_STATE_HOME", filepath.Join(subTmp, "state"))
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(subTmp, "cfg"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(subTmp, "data"))
		img, _ := seedSupervisorTestImage(t)

		// Sentinel in host user's own ~/.codex/config.toml must NEVER be modified.
		hostCodexCfg := filepath.Join(subTmp, ".codex", "config.toml")
		if err := os.MkdirAll(filepath.Dir(hostCodexCfg), 0o700); err != nil {
			t.Fatal(err)
		}
		const hostSentinel = "# host-user-codex-config-untouched\n"
		if err := os.WriteFile(hostCodexCfg, []byte(hostSentinel), 0o600); err != nil {
			t.Fatal(err)
		}

		wsHost := filepath.Join(subTmp, "repo")
		if err := os.MkdirAll(wsHost, 0o700); err != nil {
			t.Fatal(err)
		}
		realKey := randomHexSecret(t, "sk-proj-TESTCODEX-")
		id := "bscx02cd"
		now := time.Now().UTC()

		pyScript := `import os, urllib.request, json
print("BASE=" + os.environ.get("OPENAI_BASE_URL", ""))
print("KEY=" + os.environ.get("OPENAI_API_KEY", ""))
cfg = open("/home/agent/.codex/config.toml").read()
print("CFG_HAS_PROVIDER=" + str('model_provider = "gateway"' in cfg))
print("CFG_HAS_URL=" + str('base_url = "http://127.0.0.1:3128/gw/openai/v1"' in cfg))
print("CFG_HAS_ENVKEY=" + str('env_key = "OPENAI_API_KEY"' in cfg))
print("CFG_HAS_WIRE=" + str('wire_api = "responses"' in cfg))
print("CFG_NO_WS=" + str('supports_websockets = false' in cfg))
print("CFG_SANDBOX_OFF=" + str('sandbox_mode = "danger-full-access"' in cfg))
print("CFG_NO_APPROVAL=" + str('approval_policy' not in cfg))
req = urllib.request.Request(
    os.environ["OPENAI_BASE_URL"] + "/responses",
    data=json.dumps({"model": "gpt-5", "input": "hi"}).encode(),
    headers={"Content-Type": "application/json", "Authorization": "Bearer " + os.environ["OPENAI_API_KEY"]},
)
with urllib.request.urlopen(req, timeout=10) as resp:
    print("GW_STATUS=" + str(resp.status))
    print("GW_OK=" + str("hello from mock openai gateway" in resp.read().decode()))
print("CODEX_DONE")
`
		m := &host.Manifest{
			Schema:    1,
			ID:        id,
			Name:      "codex-bound",
			CreatedAt: now,
			Agent:     host.AgentInfo{Kind: "codex", Argv: []string{"python3", "-c", pyScript}},
			Cwd:       "/work/repo",
			Env: []string{
				"HOME=" + process.GuestHome,
				"USER=agent",
				"LOGNAME=agent",
				"LANG=C.UTF-8",
				"PATH=/usr/local/bin:/usr/bin:/bin",
				"TERM=xterm-256color",
				"HTTP_PROXY=" + process.GuestProxyURL,
				"HTTPS_PROXY=" + process.GuestProxyURL,
				"NO_PROXY=localhost,127.0.0.1,::1",
			},
			Term:    host.TermInfo{Term: "xterm-256color", Cols: 120, Rows: 30},
			Run:     host.Runtime{Socket: paths.Socket(id), BootID: host.BootID()},
			Status:  host.Status{State: host.StateStarting, Since: now},
			Secrets: []string{"OPENAI_API_KEY"},
			Image:   img,
			Wall: &host.WallRecord{
				Level:          "process",
				Driver:         process.DriverName,
				Version:        probe.Version,
				Preset:         string(egress.PresetBalanced),
				WorkspaceHost:  wsHost,
				WorkspaceGuest: "/work/repo",
				StateDirs:      []string{".codex/sessions"},
				BoundSecrets: []api.SecretBind{{
					Name:   "OPENAI_API_KEY",
					Hosts:  []string{"api.openai.com"},
					Header: "Authorization",
					Format: "Bearer {value}",
					Route:  "openai",
				}},
				At: now,
			},
		}
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}

		egClient := startInProcessEgressForMock(t, id, "codex", egress.DefaultGatewayRoutes("codex"), mock)
		sb := NewProcessSandbox(id, helperBin, m)
		supDone := make(chan error, 1)
		go func() {
			supDone <- runTestSupervisor(id, sb, Options{
				HeartbeatTimeout: 10 * time.Second,
				TickInterval:     200 * time.Millisecond,
				StopGrace:        3 * time.Second,
				Egress:           egClient,
			})
		}()

		deliverSecretsToSupervisor(t, id, map[string]api.Secret{"OPENAI_API_KEY": api.Secret(realKey)})
		waitForSupervisorReady(t, id)
		out := waitForOutput(t, id, "CODEX_DONE")

		wantPlaceholder := guest.GatewayPlaceholder("OPENAI_API_KEY")
		for _, expect := range []string{
			"BASE=http://127.0.0.1:3128/gw/openai/v1",
			"KEY=" + wantPlaceholder,
			"CFG_HAS_PROVIDER=True",
			"CFG_HAS_URL=True",
			"CFG_HAS_ENVKEY=True",
			"CFG_HAS_WIRE=True",
			"CFG_NO_WS=True",
			"CFG_SANDBOX_OFF=True",
			"CFG_NO_APPROVAL=True",
			"GW_STATUS=200",
			"GW_OK=True",
		} {
			if !strings.Contains(out, expect) {
				t.Errorf("codex output missing %q:\n%s", expect, out)
			}
		}
		if strings.Contains(out, realKey) {
			t.Fatalf("real key leaked into sandbox output!")
		}
		gotHostCfg, err := os.ReadFile(hostCodexCfg)
		if err != nil || string(gotHostCfg) != hostSentinel {
			t.Fatalf("host ~/.codex/config.toml was modified: %q (%v)", string(gotHostCfg), err)
		}

		var gotReal bool
		for _, req := range mock.requests() {
			if req.Path == "/v1/responses" && req.Header.Get("Authorization") == "Bearer "+realKey {
				gotReal = true
			}
		}
		if !gotReal {
			t.Fatalf("mock upstream never received real Authorization header")
		}
		assertNoSecretOnDisk(t, realKey, paths.SessionDir(id), paths.RuntimeDir(), filepath.Join(subTmp, "state"), filepath.Join(subTmp, "data"))

		_, _ = host.HolderRequest(id, "kill", nil, 3*time.Second)
		<-supDone
	})

	t.Run("custom_bound_secret_exposed_secret_and_live_arm", func(t *testing.T) {
		subTmp := t.TempDir()
		t.Setenv("HOME", subTmp)
		t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
		t.Setenv("XDG_STATE_HOME", filepath.Join(subTmp, "state"))
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(subTmp, "cfg"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(subTmp, "data"))
		img, _ := seedSupervisorTestImage(t)

		wsHost := filepath.Join(subTmp, "repo")
		if err := os.MkdirAll(wsHost, 0o700); err != nil {
			t.Fatal(err)
		}
		acmeKey1 := randomHexSecret(t, "acme-real-1-")
		acmeKey2 := randomHexSecret(t, "acme-real-2-")
		exposedVal := randomHexSecret(t, "exposed-only-")
		id := "bscu03ef"
		now := time.Now().UTC()

		m := &host.Manifest{
			Schema:    1,
			ID:        id,
			Name:      "custom-bound",
			CreatedAt: now,
			Agent:     host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			Cwd:       "/work/repo",
			Env: []string{
				"HOME=" + process.GuestHome,
				"USER=agent",
				"LOGNAME=agent",
				"LANG=C.UTF-8",
				"PATH=/usr/local/bin:/usr/bin:/bin",
				"TERM=xterm-256color",
				"HTTP_PROXY=" + process.GuestProxyURL,
				"HTTPS_PROXY=" + process.GuestProxyURL,
				"NO_PROXY=localhost,127.0.0.1,::1",
			},
			Term:    host.TermInfo{Term: "xterm-256color", Cols: 120, Rows: 30},
			Run:     host.Runtime{Socket: paths.Socket(id), BootID: host.BootID()},
			Status:  host.Status{State: host.StateStarting, Since: now},
			Secrets: []string{"ACME_KEY", "EXPOSED_VAR"},
			Image:   img,
			Wall: &host.WallRecord{
				Level:          "process",
				Driver:         process.DriverName,
				Version:        probe.Version,
				Preset:         string(egress.PresetBalanced),
				WorkspaceHost:  wsHost,
				WorkspaceGuest: "/work/repo",
				BoundSecrets: []api.SecretBind{{
					Name:   "ACME_KEY",
					Hosts:  []string{"api.acme.test"},
					Header: "X-Acme-Token",
					Format: "{value}",
					Route:  "acme",
				}},
				ExposedSecrets: []string{"EXPOSED_VAR"},
				At:             now,
			},
		}
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}

		routes := append(egress.DefaultGatewayRoutes("shell"), egress.GatewayRouteConfig{
			Route:    "acme",
			Upstream: "https://api.acme.test",
		})
		egClient := startInProcessEgressForMock(t, id, "shell", routes, mock)
		sb := NewProcessSandbox(id, helperBin, m)
		supDone := make(chan error, 1)
		go func() {
			supDone <- runTestSupervisor(id, sb, Options{
				HeartbeatTimeout: 10 * time.Second,
				TickInterval:     200 * time.Millisecond,
				StopGrace:        3 * time.Second,
				Egress:           egClient,
			})
		}()

		deliverSecretsToSupervisor(t, id, map[string]api.Secret{
			"ACME_KEY":    api.Secret(acmeKey1),
			"EXPOSED_VAR": api.Secret(exposedVal),
		})
		waitForSupervisorReady(t, id)

		cmd1 := `python3 -c 'import os, urllib.request; print("ACME_ENV=" + os.environ.get("ACME_KEY","")); print("EXP_ENV=" + os.environ.get("EXPOSED_VAR","")); r=urllib.request.urlopen("http://127.0.0.1:3128/gw/acme/v1/ping", timeout=10); print("ACME_STATUS1=" + str(r.status))'`
		if _, err := host.HolderRequest(id, "send", map[string]any{"text": cmd1, "enter": true}, 3*time.Second); err != nil {
			t.Fatal(err)
		}
		out := waitForOutput(t, id, "ACME_STATUS1=200")
		if !strings.Contains(out, "ACME_ENV="+guest.GatewayPlaceholder("ACME_KEY")) {
			t.Errorf("ACME_KEY should be placeholder in guest env:\n%s", out)
		}
		if !strings.Contains(out, "EXP_ENV="+exposedVal) {
			t.Errorf("EXPOSED_VAR missing from guest env:\n%s", out)
		}
		if strings.Contains(out, acmeKey1) {
			t.Fatal("bound secret ACME_KEY leaked into guest env!")
		}

		// Live re-arm with acmeKey2 via supervisor "arm" op.
		if _, err := host.HolderRequest(id, "arm", host.SecretsPayload{
			Env: map[string]api.Secret{"ACME_KEY": api.Secret(acmeKey2)},
		}, 3*time.Second); err != nil {
			t.Fatalf("live arm failed: %v", err)
		}
		cmd2 := `python3 -c 'import urllib.request; r=urllib.request.urlopen("http://127.0.0.1:3128/gw/acme/v1/ping2", timeout=10); print("ACME_STATUS2=" + str(r.status))'`
		if _, err := host.HolderRequest(id, "send", map[string]any{"text": cmd2, "enter": true}, 3*time.Second); err != nil {
			t.Fatal(err)
		}
		_ = waitForOutput(t, id, "ACME_STATUS2=200")

		var got1, got2 bool
		for _, req := range mock.requests() {
			if req.Path == "/v1/ping" && req.Header.Get("X-Acme-Token") == acmeKey1 {
				got1 = true
			}
			if req.Path == "/v1/ping2" && req.Header.Get("X-Acme-Token") == acmeKey2 {
				got2 = true
			}
		}
		if !got1 || !got2 {
			t.Fatalf("expected mock upstream to see both initial and re-armed ACME tokens: got1=%v got2=%v", got1, got2)
		}
		assertNoSecretOnDisk(t, acmeKey1, paths.SessionDir(id), paths.RuntimeDir())
		assertNoSecretOnDisk(t, acmeKey2, paths.SessionDir(id), paths.RuntimeDir())
		assertNoSecretOnDisk(t, exposedVal, paths.SessionDir(id), paths.RuntimeDir())

		_, _ = host.HolderRequest(id, "kill", nil, 3*time.Second)
		<-supDone
	})
}
