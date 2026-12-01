package engine

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/grant"
)

func testEd25519PrivateKeyPEM(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatalf("MarshalPrivateKey: %v", err)
	}
	return string(pem.EncodeToMemory(block))
}

func writeTestKeyFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	return p
}

type stubConn struct {
	calls    []client.NewArgs
	sessions []client.Session
	onNew    func(call int, a client.NewArgs) (*client.Session, error)
	closed   bool
}

func (s *stubConn) NewSession(_ context.Context, a client.NewArgs) (*client.Session, error) {
	s.calls = append(s.calls, a)
	if s.onNew != nil {
		return s.onNew(len(s.calls), a)
	}
	return &client.Session{ID: "abcd2345", Name: a.Name, Agent: a.Agent, Alive: true}, nil
}

func (s *stubConn) Sessions(context.Context) ([]client.Session, error) {
	return slices.Clone(s.sessions), nil
}

func (s *stubConn) Close() { s.closed = true }

func TestResolveSessionSecretsExcludesInheritedSSHKeys(t *testing.T) {
	t.Parallel()
	eng, _ := newIsolatedEngine(t)
	validKeyPath := writeTestKeyFile(t, testEd25519PrivateKeyPEM(t))
	// Excluded keys run a command that fails if fetched, proving they are never
	// fetched, validated, or transmitted when excluded via --set sandbox.ssh_keys=!KEY.
	settings := client.Settings{
		Secrets: map[string]any{
			"GLOBAL_KEY": map[string]any{"run": "echo not-a-key; exit 1", "kind": client.SecretKindSSHKey},
			"HOST_KEY":   map[string]any{"run": "echo not-a-key; exit 1", "kind": client.SecretKindSSHKey},
			"KEEP_KEY":   map[string]any{"run": "cat " + client.ShellQuote(validKeyPath), "kind": client.SecretKindSSHKey},
		},
	}
	settings.Sandbox.SSHKeys = []string{"GLOBAL_KEY", "KEEP_KEY"}
	h := client.Host{
		Name:    "box",
		Trusted: true,
		Sandbox: &client.HostSandbox{
			SSHKeys: []string{"HOST_KEY"},
		},
	}
	req := StartSessionRequest{
		Agent: "shell",
		Sets:  []string{"sandbox.ssh_keys=!GLOBAL_KEY", "sandbox.ssh_keys=!HOST_KEY"},
	}

	sshKeyNames, vals, _, err := eng.resolveSessionSecrets(context.Background(), settings, &h, nil, req, api.LevelProcess, "", NopObserver{})
	if err != nil {
		t.Fatalf("resolveSessionSecrets: %v", err)
	}
	if !slices.Equal(sshKeyNames, []string{"KEEP_KEY"}) {
		t.Fatalf("sshKeyNames = %v, want [KEEP_KEY]", sshKeyNames)
	}
	if _, leaked := vals["GLOBAL_KEY"]; leaked {
		t.Fatal("excluded GLOBAL_KEY was fetched")
	}
	if _, leaked := vals["HOST_KEY"]; leaked {
		t.Fatal("excluded HOST_KEY was fetched")
	}
	if len(vals["KEEP_KEY"]) == 0 {
		t.Fatal("expected KEEP_KEY value to be fetched")
	}
}

func TestSimpleStartEnforcesPolicyLayersLockdownAndResolvesSecrets(t *testing.T) {
	t.Parallel()
	validKeyPath := writeTestKeyFile(t, testEd25519PrivateKeyPEM(t))
	cfg := `
[profiles.strict]
network.unknown = "deny"

[lock]
sandbox.wall = "gvisor"

[sandbox]
secrets = ["API_KEY"]
ssh_keys = ["DEPLOY_KEY"]

[secrets.API_KEY]
run = "printf sk-test"
hosts = ["api.example.com"]

[secrets.DEPLOY_KEY]
run = "cat ` + validKeyPath + `"
kind = "ssh-key"
`
	eng, store := newIsolatedEngine(t)
	if err := os.MkdirAll(store.ConfigDir(), 0o700); err != nil {
		t.Fatalf("mkdir config: %v", err)
	}
	if err := os.WriteFile(store.SettingsPath(), []byte(cfg), 0o600); err != nil {
		t.Fatalf("write config.toml: %v", err)
	}
	if err := store.SetLaptopLockdown(context.Background(), true, "box"); err != nil {
		t.Fatalf("SetLaptopLockdown: %v", err)
	}

	fc := &stubConn{}
	h := client.Host{Name: "box", Trusted: true, WallFloor: api.LevelGVisor}

	// Weakening a locked setting fails even with SkipPolicyLayers: true.
	_, err := eng.StartSession(context.Background(), StartSessionRequest{
		Host:             h,
		Conn:             fc,
		Agent:            "shell",
		BaseArgs:         &client.NewArgs{Agent: "shell", Wall: api.LevelProcess, Downgrade: true},
		SkipPolicyLayers: true,
		SkipResources:    true,
		SkipRemember:     true,
	}, nil)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "policy_locked" {
		t.Fatalf("locked wall override err = %v, want policy_locked", err)
	}

	// Valid simple start enforces profile, lockdown layer, gateway secrets,
	// secret bindings, and SSH keys.
	res, err := eng.StartSession(context.Background(), StartSessionRequest{
		Host:             h,
		Conn:             fc,
		Agent:            "shell",
		BaseArgs:         &client.NewArgs{Agent: "shell", Profile: "strict"},
		SkipPolicyLayers: true,
		SkipResources:    true,
		SkipRemember:     true,
	}, nil)
	if err != nil {
		t.Fatalf("StartSession(simple): %v", err)
	}
	got := res.ResolvedArgs
	if got.NetworkUnknown != "deny" || got.Profile != "strict" {
		t.Fatalf("profile policy not applied: %+v", got)
	}
	if !grant.HasLockdownLayer(got.Layers) {
		t.Fatalf("expected laptop lockdown layer in simple start Layers: %+v", got.Layers)
	}
	if string(got.Secrets["API_KEY"]) != "sk-test" {
		t.Fatalf("API_KEY secret = %q, want sk-test", got.Secrets["API_KEY"])
	}
	if !slices.Equal(got.SSHKeys, []string{"DEPLOY_KEY"}) {
		t.Fatalf("SSHKeys = %v, want [DEPLOY_KEY]", got.SSHKeys)
	}
	if bind, ok := got.SecretBinds["API_KEY"]; !ok || !slices.Contains(bind.Hosts, "api.example.com") {
		t.Fatalf("SecretBinds = %+v, want API_KEY bound to api.example.com", got.SecretBinds)
	}

	// Pre-populated BaseArgs.Secrets (launcher retry) must not re-fetch secrets.
	fetchCalls := 0
	retryRes, err := eng.StartSession(context.Background(), StartSessionRequest{
		Host: h,
		Conn: fc,
		BaseArgs: &client.NewArgs{
			Agent:   "shell",
			Profile: "strict",
			Secrets: map[string]api.Secret{"API_KEY": "already-fetched"},
		},
		SkipPolicyLayers: true,
		SkipResources:    true,
		SkipRemember:     true,
		FetchSecrets: func(context.Context, client.Host) (map[string]api.Secret, error) {
			fetchCalls++
			return nil, errors.New("should not re-fetch")
		},
	}, nil)
	if err != nil {
		t.Fatalf("retry StartSession: %v", err)
	}
	if fetchCalls != 0 || string(retryRes.ResolvedArgs.Secrets["API_KEY"]) != "already-fetched" {
		t.Fatalf("retry re-fetched secrets: calls=%d got=%v", fetchCalls, retryRes.ResolvedArgs.Secrets)
	}
}

func TestPrepareFullStartUsesFreshContextAfterDial(t *testing.T) {
	t.Parallel()
	var dialCtx context.Context
	fc := &stubConn{}
	_, store := newIsolatedEngine(t)
	eng := New(Deps{
		Store: store,
		Dial: func(ctx context.Context, _ client.Host, _ bool) (SessionConn, error) {
			dialCtx = ctx
			return fc, nil
		},
	})

	var probeDialCancelled bool
	var probeCtxErr error
	var probeDeadline time.Time
	prep, err := eng.PrepareSessionStart(context.Background(), StartSessionRequest{
		Host:          client.Host{Name: "box"},
		Agent:         "shell",
		SkipResources: true,
		SkipRemember:  true,
		ProbeWall: func(ctx context.Context) (string, error) {
			probeDialCancelled = dialCtx != nil && errors.Is(dialCtx.Err(), context.Canceled)
			probeCtxErr = ctx.Err()
			probeDeadline, _ = ctx.Deadline()
			return api.LevelProcess, nil
		},
	}, nil)
	if err != nil {
		t.Fatalf("PrepareSessionStart: %v", err)
	}
	defer prep.Close()

	if !probeDialCancelled {
		t.Fatal("expected dial context to be cancelled before post-dial wall probe")
	}
	if probeCtxErr != nil {
		t.Fatalf("post-dial probe received cancelled/expired context: %v", probeCtxErr)
	}
	if time.Until(probeDeadline) < 30*time.Second {
		t.Fatalf("post-dial probe deadline too short: %v", time.Until(probeDeadline))
	}
}
