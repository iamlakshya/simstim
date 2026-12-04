package engine

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/proto"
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

	sshKeyNames, vals, _, err := eng.resolveSessionSecrets(context.Background(), settings, &h, nil, req, api.LevelProcess, nil, "", NopObserver{})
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

func TestProfileAndRepoSSHKeyExclusionsAreNotRestored(t *testing.T) {
	t.Parallel()
	eng, store := newIsolatedEngine(t)
	validKeyPath := writeTestKeyFile(t, testEd25519PrivateKeyPEM(t))
	// Excluded keys exit 1 if fetched, proving policy resolution runs before
	// credential fetching and does not re-merge lower layers.
	cfg := `
[sandbox]
ssh_keys = ["GLOBAL_DROP", "KEEP_KEY"]

[profiles.restricted.sandbox]
ssh_keys = ["!GLOBAL_DROP", "!HOST_DROP"]

[secrets.GLOBAL_DROP]
run = "echo should-not-run; exit 1"
kind = "ssh-key"

[secrets.HOST_DROP]
run = "echo should-not-run; exit 1"
kind = "ssh-key"

[secrets.KEEP_KEY]
run = "cat ` + validKeyPath + `"
kind = "ssh-key"
`
	if err := os.MkdirAll(store.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store.SettingsPath(), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	fc := &stubConn{}
	h := client.Host{
		Name:      "box",
		Trusted:   true,
		WallFloor: api.LevelProcess,
		Sandbox:   &client.HostSandbox{SSHKeys: []string{"HOST_DROP"}},
	}
	res, err := eng.StartSession(context.Background(), StartSessionRequest{
		Host:          h,
		Conn:          fc,
		Agent:         "shell",
		Profile:       "restricted",
		SkipResources: true,
		SkipRemember:  true,
	}, nil)
	if err != nil {
		t.Fatalf("StartSession with profile SSH key exclusions: %v", err)
	}
	got := res.ResolvedArgs
	if !slices.Equal(got.SSHKeys, []string{"KEEP_KEY"}) {
		t.Fatalf("SSHKeys = %v, want [KEEP_KEY]", got.SSHKeys)
	}
	if _, leaked := got.Secrets["GLOBAL_DROP"]; leaked {
		t.Fatal("profile-excluded GLOBAL_DROP leaked into session secrets")
	}
	if _, leaked := got.Secrets["HOST_DROP"]; leaked {
		t.Fatal("profile-excluded HOST_DROP leaked into session secrets")
	}
	if len(got.Secrets["KEEP_KEY"]) == 0 {
		t.Fatal("expected KEEP_KEY value to be fetched")
	}
}

func TestSessionCLICredentialsOverrideProfileExclusions(t *testing.T) {
	t.Parallel()
	eng, store := newIsolatedEngine(t)
	validKeyPath := writeTestKeyFile(t, testEd25519PrivateKeyPEM(t))
	cfg := `
[sandbox]
secrets = ["API_KEY", "KEEP_SEC"]
ssh_keys = ["DEPLOY_KEY", "KEEP_KEY"]

[profiles.restricted.sandbox]
secrets = ["!API_KEY"]
ssh_keys = ["!DEPLOY_KEY"]

[secrets.API_KEY]
run = "printf sk-api"
hosts = ["api.example.com"]

[secrets.KEEP_SEC]
run = "printf sk-keep"
hosts = ["keep.example.com"]

[secrets.DEPLOY_KEY]
run = "cat ` + validKeyPath + `"
kind = "ssh-key"

[secrets.KEEP_KEY]
run = "cat ` + validKeyPath + `"
kind = "ssh-key"
`
	if err := os.MkdirAll(store.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store.SettingsPath(), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	baseHost := client.Host{
		Name:      "box",
		Trusted:   true,
		WallFloor: api.LevelProcess,
		Secrets:   []string{"API_KEY"},
	}

	t.Run("default keeps profile exclusions", func(t *testing.T) {
		res, err := eng.StartSession(context.Background(), StartSessionRequest{
			Host:          baseHost,
			Conn:          &stubConn{},
			Agent:         "shell",
			Profile:       "restricted",
			SkipResources: true,
			SkipRemember:  true,
		}, nil)
		if err != nil {
			t.Fatalf("StartSession: %v", err)
		}
		got := res.ResolvedArgs
		if !slices.Equal(got.SSHKeys, []string{"KEEP_KEY"}) {
			t.Fatalf("SSHKeys = %v, want [KEEP_KEY]", got.SSHKeys)
		}
		if _, leaked := got.Secrets["API_KEY"]; leaked {
			t.Fatal("profile-excluded API_KEY leaked into session secrets")
		}
		if _, leaked := got.Secrets["DEPLOY_KEY"]; leaked {
			t.Fatal("profile-excluded DEPLOY_KEY leaked into session secrets")
		}
		if string(got.Secrets["KEEP_SEC"]) != "sk-keep" {
			t.Fatalf("KEEP_SEC = %q, want sk-keep", got.Secrets["KEEP_SEC"])
		}
	})

	t.Run("explicit --ssh-key and --secret override profile exclusions", func(t *testing.T) {
		res, err := eng.StartSession(context.Background(), StartSessionRequest{
			Host:          baseHost,
			Conn:          &stubConn{},
			Agent:         "shell",
			Profile:       "restricted",
			Secrets:       []string{"API_KEY"},
			SSHKeys:       []string{"DEPLOY_KEY"},
			SkipResources: true,
			SkipRemember:  true,
		}, nil)
		if err != nil {
			t.Fatalf("StartSession: %v", err)
		}
		got := res.ResolvedArgs
		if !slices.Equal(got.SSHKeys, []string{"KEEP_KEY", "DEPLOY_KEY"}) {
			t.Fatalf("SSHKeys = %v, want [KEEP_KEY DEPLOY_KEY]", got.SSHKeys)
		}
		if string(got.Secrets["API_KEY"]) != "sk-api" {
			t.Fatalf("API_KEY = %q, want sk-api", got.Secrets["API_KEY"])
		}
		if len(got.Secrets["DEPLOY_KEY"]) == 0 {
			t.Fatal("expected DEPLOY_KEY value to be fetched")
		}
		if _, ok := got.SecretBinds["API_KEY"]; !ok {
			t.Fatalf("API_KEY missing from SecretBinds: %+v", got.SecretBinds)
		}
	})

	t.Run("explicit --expose overrides profile exclusion", func(t *testing.T) {
		res, err := eng.StartSession(context.Background(), StartSessionRequest{
			Host:          baseHost,
			Conn:          &stubConn{},
			Agent:         "shell",
			Profile:       "restricted",
			Expose:        []string{"API_KEY"},
			SkipResources: true,
			SkipRemember:  true,
		}, nil)
		if err != nil {
			t.Fatalf("StartSession: %v", err)
		}
		got := res.ResolvedArgs
		if !slices.Equal(got.ExposedSecrets, []string{"API_KEY"}) {
			t.Fatalf("ExposedSecrets = %v, want [API_KEY]", got.ExposedSecrets)
		}
		if string(got.Secrets["API_KEY"]) != "sk-api" {
			t.Fatalf("exposed API_KEY = %q, want sk-api", got.Secrets["API_KEY"])
		}
	})

	t.Run("unwalled --ssh-key still returns ssh_key_wall under profile exclusion", func(t *testing.T) {
		_, err := eng.StartSession(context.Background(), StartSessionRequest{
			Host:          baseHost,
			Conn:          &stubConn{},
			Agent:         "shell",
			Profile:       "restricted",
			Wall:          api.LevelNone,
			Downgrade:     true,
			SSHKeys:       []string{"DEPLOY_KEY"},
			SkipResources: true,
			SkipRemember:  true,
		}, nil)
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Code != "ssh_key_wall" || ue.Kind != client.KindUsage {
			t.Fatalf("StartSession(--wall none --ssh-key DEPLOY_KEY) = %#v, want UserError{Code:ssh_key_wall, Kind:KindUsage}", err)
		}
	})

	t.Run("--set exclusions still override explicit CLI flags", func(t *testing.T) {
		res, err := eng.StartSession(context.Background(), StartSessionRequest{
			Host:          baseHost,
			Conn:          &stubConn{},
			Agent:         "shell",
			Profile:       "restricted",
			Secrets:       []string{"API_KEY"},
			SSHKeys:       []string{"DEPLOY_KEY"},
			Sets:          []string{"sandbox.secrets=!API_KEY", "sandbox.ssh_keys=!DEPLOY_KEY"},
			SkipResources: true,
			SkipRemember:  true,
		}, nil)
		if err != nil {
			t.Fatalf("StartSession: %v", err)
		}
		got := res.ResolvedArgs
		if !slices.Equal(got.SSHKeys, []string{"KEEP_KEY"}) {
			t.Fatalf("SSHKeys = %v, want [KEEP_KEY]", got.SSHKeys)
		}
		if _, leaked := got.Secrets["API_KEY"]; leaked {
			t.Fatal("--set excluded API_KEY leaked into session secrets")
		}
		if _, leaked := got.Secrets["DEPLOY_KEY"]; leaked {
			t.Fatal("--set excluded DEPLOY_KEY leaked into session secrets")
		}
	})

	t.Run("negated --ssh-key drops inherited key and cached value", func(t *testing.T) {
		res, err := eng.StartSession(context.Background(), StartSessionRequest{
			Host:    baseHost,
			Conn:    &stubConn{},
			Agent:   "shell",
			Profile: "restricted",
			SSHKeys: []string{"!KEEP_KEY"},
			FetchSecrets: func(context.Context, client.Host) (map[string]api.Secret, error) {
				return map[string]api.Secret{
					"KEEP_KEY": "fetched-keep-key",
					"API_KEY":  "fetched-excluded-api",
					"KEEP_SEC": "fetched-keep-sec",
				}, nil
			},
			SkipResources: true,
			SkipRemember:  true,
		}, nil)
		if err != nil {
			t.Fatalf("StartSession: %v", err)
		}
		got := res.ResolvedArgs
		if len(got.SSHKeys) != 0 {
			t.Fatalf("SSHKeys = %v, want empty", got.SSHKeys)
		}
		if _, leaked := got.Secrets["KEEP_KEY"]; leaked {
			t.Fatal("--ssh-key !KEEP_KEY leaked value into session secrets")
		}
		if _, leaked := got.Secrets["API_KEY"]; leaked {
			t.Fatal("profile-excluded API_KEY leaked from FetchSecrets override")
		}
		if string(got.Secrets["KEEP_SEC"]) != "fetched-keep-sec" {
			t.Fatalf("KEEP_SEC = %q, want fetched-keep-sec", got.Secrets["KEEP_SEC"])
		}
	})
}

func TestPreFetchedSecretsRespectExclusionsAndFetchOnlyMissing(t *testing.T) {
	t.Parallel()
	eng, _ := newIsolatedEngine(t)
	validKeyPath := writeTestKeyFile(t, testEd25519PrivateKeyPEM(t))
	settings := client.Settings{
		Secrets: map[string]any{
			"DROP_TOK": map[string]any{"run": "echo should-not-fetch; exit 1", "hosts": []any{"drop.example.com"}},
			"KEEP_TOK": map[string]any{"run": "echo should-not-refetch; exit 1", "hosts": []any{"keep.example.com"}},
			"NEW_TOK":  map[string]any{"run": "printf newly-fetched", "hosts": []any{"new.example.com"}},
			"DROP_KEY": map[string]any{"run": "echo should-not-fetch; exit 1", "kind": client.SecretKindSSHKey},
			"KEEP_KEY": map[string]any{"run": "cat " + client.ShellQuote(validKeyPath), "kind": client.SecretKindSSHKey},
		},
	}
	h := client.Host{Name: "box", Trusted: true}
	req := StartSessionRequest{
		Agent:   "shell",
		Secrets: []string{"DROP_TOK", "KEEP_TOK", "NEW_TOK"},
		SSHKeys: []string{"DROP_KEY", "KEEP_KEY"},
		Sets:    []string{"sandbox.secrets=!DROP_TOK", "sandbox.ssh_keys=!DROP_KEY"},
		PreFetchedSecrets: map[string]api.Secret{
			"DROP_TOK": "cached-drop-tok",
			"KEEP_TOK": "cached-keep-tok",
			"DROP_KEY": "cached-drop-key",
			"KEEP_KEY": "cached-keep-key",
			"STALE":    "cached-stale",
		},
		SecretBinds: map[string]api.SecretBind{
			"DROP_TOK": {Hosts: []string{"drop.example.com"}},
			"KEEP_TOK": {Hosts: []string{"keep.example.com"}},
		},
	}
	sshKeys, vals, binds, err := eng.resolveSessionSecrets(context.Background(), settings, &h, nil, req, api.LevelProcess, nil, "", NopObserver{})
	if err != nil {
		t.Fatalf("resolveSessionSecrets: %v", err)
	}
	if !slices.Equal(sshKeys, []string{"KEEP_KEY"}) {
		t.Fatalf("sshKeys = %v, want [KEEP_KEY]", sshKeys)
	}
	if _, leaked := vals["DROP_TOK"]; leaked {
		t.Fatal("excluded DROP_TOK remained in cached values")
	}
	if _, leaked := vals["DROP_KEY"]; leaked {
		t.Fatal("excluded DROP_KEY remained in cached values")
	}
	if _, leaked := vals["STALE"]; leaked {
		t.Fatal("unallowed STALE remained in cached values")
	}
	if string(vals["KEEP_TOK"]) != "cached-keep-tok" || string(vals["KEEP_KEY"]) != "cached-keep-key" {
		t.Fatalf("cached allowed values not preserved: %+v", vals)
	}
	if string(vals["NEW_TOK"]) != "newly-fetched" {
		t.Fatalf("missing NEW_TOK = %q, want newly-fetched", vals["NEW_TOK"])
	}
	if _, leaked := binds["DROP_TOK"]; leaked {
		t.Fatal("excluded DROP_TOK remained in SecretBinds")
	}
	if _, ok := binds["KEEP_TOK"]; !ok {
		t.Fatalf("KEEP_TOK missing from SecretBinds: %+v", binds)
	}
	if bind, ok := binds["NEW_TOK"]; !ok || !slices.Contains(bind.Hosts, "new.example.com") {
		t.Fatalf("NEW_TOK missing from SecretBinds: %+v", binds)
	}

	t.Run("opposite-list exclusions preserve selected SSH keys and secrets", func(t *testing.T) {
		crossSettings := client.Settings{
			Secrets: map[string]any{
				"KEEP_TOK": map[string]any{"run": "echo should-not-refetch; exit 1", "hosts": []any{"keep.example.com"}},
				"CACHED_K": map[string]any{"run": "echo should-not-refetch; exit 1", "kind": client.SecretKindSSHKey},
				"NEW_KEY":  map[string]any{"run": "cat " + client.ShellQuote(validKeyPath), "kind": client.SecretKindSSHKey},
			},
		}
		crossReq := StartSessionRequest{
			Agent:   "shell",
			Secrets: []string{"KEEP_TOK"},
			SSHKeys: []string{"CACHED_K", "NEW_KEY"},
			Sets: []string{
				"sandbox.secrets=!CACHED_K",
				"sandbox.secrets=!NEW_KEY",
				"sandbox.ssh_keys=!KEEP_TOK",
			},
			PreFetchedSecrets: map[string]api.Secret{
				"KEEP_TOK": "cached-keep-tok",
				"CACHED_K": "cached-ssh-key",
			},
		}
		gotSSH, gotVals, _, gerr := eng.resolveSessionSecrets(context.Background(), crossSettings, &h, nil, crossReq, api.LevelProcess, nil, "", NopObserver{})
		if gerr != nil {
			t.Fatalf("resolveSessionSecrets(cross-list): %v", gerr)
		}
		if !slices.Equal(gotSSH, []string{"CACHED_K", "NEW_KEY"}) {
			t.Fatalf("sshKeys = %v, want [CACHED_K NEW_KEY]", gotSSH)
		}
		if string(gotVals["KEEP_TOK"]) != "cached-keep-tok" {
			t.Fatalf("KEEP_TOK = %q, want cached-keep-tok", gotVals["KEEP_TOK"])
		}
		if string(gotVals["CACHED_K"]) != "cached-ssh-key" {
			t.Fatalf("CACHED_K = %q, want cached-ssh-key", gotVals["CACHED_K"])
		}
		if len(gotVals["NEW_KEY"]) == 0 {
			t.Fatalf("NEW_KEY material missing after missing-key fetch: %+v", gotVals)
		}

		overrideReq := StartSessionRequest{
			Agent:   "shell",
			SSHKeys: []string{"CACHED_K"},
			Sets:    []string{"sandbox.secrets=!CACHED_K"},
			FetchSecrets: func(context.Context, client.Host) (map[string]api.Secret, error) {
				return map[string]api.Secret{
					"CACHED_K": "override-ssh-key",
				}, nil
			},
		}
		gotSSH, gotVals, _, gerr = eng.resolveSessionSecrets(context.Background(), crossSettings, &h, nil, overrideReq, api.LevelProcess, nil, "", NopObserver{})
		if gerr != nil {
			t.Fatalf("resolveSessionSecrets(override cross-list): %v", gerr)
		}
		if !slices.Equal(gotSSH, []string{"CACHED_K"}) || string(gotVals["CACHED_K"]) != "override-ssh-key" {
			t.Fatalf("override cross-list = (%v, %+v), want CACHED_K retained", gotSSH, gotVals)
		}
	})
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

	// Weakening a locked setting via BaseArgs fails through the unified full pipeline.
	_, err := eng.StartSession(context.Background(), StartSessionRequest{
		Host:          h,
		Conn:          fc,
		Agent:         "shell",
		BaseArgs:      &client.NewArgs{Agent: "shell", Wall: api.LevelProcess, Downgrade: true},
		SkipResources: true,
		SkipRemember:  true,
	}, nil)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "policy_locked" {
		t.Fatalf("locked wall override err = %v, want policy_locked", err)
	}

	// Valid BaseArgs start enforces profile, lockdown layer, gateway secrets,
	// secret bindings, and SSH keys.
	res, err := eng.StartSession(context.Background(), StartSessionRequest{
		Host:          h,
		Conn:          fc,
		Agent:         "shell",
		BaseArgs:      &client.NewArgs{Agent: "shell", Profile: "strict"},
		SkipResources: true,
		SkipRemember:  true,
	}, nil)
	if err != nil {
		t.Fatalf("StartSession(BaseArgs): %v", err)
	}
	got := res.ResolvedArgs
	if got.NetworkUnknown != "deny" || got.Profile != "strict" {
		t.Fatalf("profile policy not applied: %+v", got)
	}
	if !grant.HasLockdownLayer(got.Layers) {
		t.Fatalf("expected laptop lockdown layer in BaseArgs start Layers: %+v", got.Layers)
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
			Agent:       "shell",
			Profile:     "strict",
			Secrets:     map[string]api.Secret{"API_KEY": "already-fetched", "DEPLOY_KEY": got.Secrets["DEPLOY_KEY"]},
			SSHKeys:     []string{"DEPLOY_KEY"},
			SecretBinds: got.SecretBinds,
		},
		SkipResources: true,
		SkipRemember:  true,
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

	t.Run("BaseArgs preserves all launch fields and explicit request fields win", func(t *testing.T) {
		baseOnly := &client.NewArgs{
			Name:             "from-base",
			Agent:            "claude",
			AgentArgs:        []string{"-p", "hi"},
			Continue:         true,
			Argv:             []string{"sh", "-c", "echo hi"},
			Cwd:              "/srv/app",
			MakeFolder:       true,
			Worktree:         true,
			Base:             "origin/main",
			Inline:           true,
			Task:             "base-task",
			RemoveOnExit:     true,
			RemoveWaitAttach: true,
			Setup:            api.SetupSkip,
			CPUs:             3,
			MemoryMax:        2 << 30,
			Need:             &api.Need{MinLevel: api.LevelGVisor, Memory: 1 << 30},
			PlacedBy:         "auto",
			PlaceReason:      "best fit",
			Cols:             132,
			Rows:             42,
			Term:             "xterm-256color",
			GuestHome:        "/home/dev",
			WorkspaceGuest:   "/work/app",
			GuestCwd:         "/work/app/sub",
			Secrets:          map[string]api.Secret{"API_KEY": "cached", "DEPLOY_KEY": got.Secrets["DEPLOY_KEY"]},
			SSHKeys:          []string{"DEPLOY_KEY"},
			SecretBinds:      got.SecretBinds,
		}
		baseRes, berr := eng.StartSession(context.Background(), StartSessionRequest{
			Host:          h,
			Conn:          fc,
			BaseArgs:      baseOnly,
			SkipResources: true,
			SkipRemember:  true,
		}, nil)
		if berr != nil {
			t.Fatalf("StartSession(BaseArgs launch fields): %v", berr)
		}
		ga := baseRes.ResolvedArgs
		if ga.Name != "from-base" || ga.Agent != "claude" || !slices.Equal(ga.AgentArgs, []string{"-p", "hi"}) || !ga.Continue {
			t.Fatalf("launch identity/agent fields lost: %+v", ga)
		}
		if !slices.Equal(ga.Argv, []string{"sh", "-c", "echo hi"}) || ga.Cwd != "/srv/app" || !ga.MakeFolder || !ga.Worktree || ga.Base != "origin/main" {
			t.Fatalf("argv/cwd/worktree/base fields lost: %+v", ga)
		}
		if !ga.Inline || ga.Task != "base-task" || !ga.RemoveOnExit || !ga.RemoveWaitAttach || ga.Setup != api.SetupSkip {
			t.Fatalf("task/rm/setup/inline fields lost: %+v", ga)
		}
		if ga.CPUs != 3 || ga.MemoryMax != 2<<30 || ga.Need == nil || ga.Need.MinLevel != api.LevelGVisor || ga.PlacedBy != "auto" || ga.PlaceReason != "best fit" {
			t.Fatalf("sizing/placement fields lost: %+v", ga)
		}
		if ga.Cols != 132 || ga.Rows != 42 || ga.Term != "xterm-256color" || ga.GuestHome != "/home/dev" || ga.WorkspaceGuest != "/work/app" || ga.GuestCwd != "/work/app/sub" {
			t.Fatalf("terminal/guest mirror fields lost: %+v", ga)
		}

		// Explicit request fields take precedence over BaseArgs.
		overrideRes, oerr := eng.StartSession(context.Background(), StartSessionRequest{
			Host:          h,
			Conn:          fc,
			BaseArgs:      baseOnly,
			Name:          "explicit-name",
			AgentArgs:     []string{"--explicit"},
			Argv:          []string{"true"},
			Base:          "release",
			Task:          "explicit-task",
			CPUs:          6,
			CPUsSet:       true,
			Terminal:      Terminal{Cols: 80, Rows: 24, Term: "vt100"},
			SkipResources: true,
			SkipRemember:  true,
		}, nil)
		if oerr != nil {
			t.Fatalf("StartSession(BaseArgs explicit override): %v", oerr)
		}
		oa := overrideRes.ResolvedArgs
		if oa.Name != "explicit-name" || !slices.Equal(oa.AgentArgs, []string{"--explicit"}) || !slices.Equal(oa.Argv, []string{"true"}) || oa.Base != "release" || oa.Task != "explicit-task" || oa.CPUs != 6 || oa.Cols != 80 || oa.Term != "vt100" {
			t.Fatalf("explicit request fields did not override BaseArgs: %+v", oa)
		}

		// Worktree from BaseArgs is normalised before PrepareStartResources runs.
		_, serr := eng.PrepareSessionStart(context.Background(), StartSessionRequest{
			Host:     h,
			Conn:     fc,
			BaseArgs: &client.NewArgs{Agent: "shell", Worktree: true},
			SeedDirs: []string{t.TempDir()},
		}, nil)
		var sue *client.UserError
		if !errors.As(serr, &sue) || sue.Code != "flags_conflict" {
			t.Fatalf("PrepareSessionStart(BaseArgs.Worktree + SeedDirs) = %#v, want flags_conflict", serr)
		}
	})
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

func TestCreateSessionDefaultsToEngineStoreForTrust(t *testing.T) {
	t.Parallel()
	engA, storeA := newIsolatedEngine(t)
	engB, storeB := newIsolatedEngine(t)

	if _, err := storeA.RememberSetupContext(context.Background(), "box", "/repo/a", true, "hash-a"); err != nil {
		t.Fatalf("storeA.RememberSetupContext: %v", err)
	}
	if _, err := storeA.RememberGrantsContext(context.Background(), "box", "/repo/a", "ghash-a", map[string]bool{"api.example.com": true}); err != nil {
		t.Fatalf("storeA.RememberGrantsContext: %v", err)
	}

	fcA := &stubConn{}
	resA, err := engA.CreateSession(context.Background(), CreateSessionRequest{
		Host:               client.Host{Name: "box"},
		Conn:               fcA,
		Args:               client.NewArgs{Agent: "shell", Cwd: "/repo/a"},
		SkipRuntimeUpgrade: true,
	}, nil)
	if err != nil {
		t.Fatalf("engA.CreateSession: %v", err)
	}
	if resA.ResolvedArgs.SetupHashes["/repo/a"] != "hash-a" {
		t.Fatalf("engA SetupHashes = %+v, want hash-a", resA.ResolvedArgs.SetupHashes)
	}
	if resA.ResolvedArgs.GrantTrust["/repo/a"].Hash != "ghash-a" {
		t.Fatalf("engA GrantTrust = %+v, want ghash-a", resA.ResolvedArgs.GrantTrust)
	}

	// Engine B with its own Store must not inherit Engine A's trust answers,
	// and answering interactively must persist only to storeB.
	var askedSetup bool
	fcB := &stubConn{
		onNew: func(call int, a client.NewArgs) (*client.Session, error) {
			if call == 1 {
				if len(a.SetupHashes) != 0 || len(a.GrantTrust) != 0 {
					t.Fatalf("engB leaked trust from storeA: setup=%+v grant=%+v", a.SetupHashes, a.GrantTrust)
				}
				raw, _ := json.Marshal(client.SetupQuestion{Repo: "/repo/a", Script: "." + brand.Name + "/setup", Hash: "hash-b"})
				return nil, &client.UserError{Msg: "setup_trust", Code: api.CodeSetupTrust, Data: raw}
			}
			return &client.Session{ID: "abcd2345", Name: "ok", Alive: true}, nil
		},
	}
	obsB := FuncObserver{
		OnAsk: func(_ context.Context, _ Question) (Answer, error) {
			askedSetup = true
			return Answer{Confirmed: true}, nil
		},
	}
	if _, err := engB.CreateSession(context.Background(), CreateSessionRequest{
		Host:               client.Host{Name: "box"},
		Conn:               fcB,
		Args:               client.NewArgs{Agent: "shell", Cwd: "/repo/a"},
		SkipRuntimeUpgrade: true,
	}, obsB); err != nil {
		t.Fatalf("engB.CreateSession: %v", err)
	}
	if !askedSetup {
		t.Fatal("expected engB to ask setup question instead of reusing storeA")
	}
	if got := storeB.LoadSetupAnswers("box"); got.Hashes["/repo/a"] != "hash-b" {
		t.Fatalf("storeB setup answers = %+v, want hash-b", got)
	}
	if got := storeA.LoadSetupAnswers("box"); got.Hashes["/repo/a"] != "hash-a" {
		t.Fatalf("storeA setup answers clobbered: %+v", got)
	}
}

type failingStageTransport struct {
	gotRemote string
	err       error
}

func (f *failingStageTransport) Run(context.Context, string, io.Reader) ([]byte, error) {
	return nil, f.err
}

func (f *failingStageTransport) Start(_ context.Context, remote string) (client.Proc, error) {
	f.gotRemote = remote
	return nil, f.err
}

func (f *failingStageTransport) ReachHint() string { return "check host" }

func TestUploadStagedResourcesUsesEngineProviderAndSurfacesCleanupFailure(t *testing.T) {
	t.Parallel()
	stageErr := errors.New("stage transport boom")
	stageTr := &failingStageTransport{err: stageErr}
	m := clienttest.NewMachine(client.MachineRunning, stageTr)
	eng, _ := newIsolatedEngine(t, fakeEngineProvider{name: "fake", lc: m})
	h := client.Host{Name: "box", Machine: &client.Machine{Provider: "fake", ID: "fake-1"}}

	_, _, err := eng.uploadStagedResources(context.Background(), h, "abcd2345", &StartSessionResources{})
	if !errors.Is(err, stageErr) {
		t.Fatalf("uploadStagedResources err = %v, want %v", err, stageErr)
	}
	if !strings.Contains(stageTr.gotRemote, "sftp --stage") {
		t.Fatalf("injected provider did not receive stage sftp command: %q", stageTr.gotRemote)
	}

	// Verify deferred-session cleanup failure preserves both the primary error,
	// cleanup failure details, retained session address, and emits a StepWarn.
	bridgeTr := &clienttest.Transport{
		Features: []string{"sandbox", api.FeatureSFTP, api.FeatureSeed},
	}
	bridgeTr.Fail(api.OpDelete, &proto.Error{Code: "delete_failed", Message: "delete refused"})
	bridgeMachine := clienttest.NewMachine(client.MachineRunning, bridgeTr)
	eng2, _ := newIsolatedEngine(t, fakeEngineProvider{name: "fake-bridge", lc: bridgeMachine})
	h2 := client.Host{Name: "box", Machine: &client.Machine{Provider: "fake-bridge", ID: "fake-2"}}
	conn, err := eng2.dialSession(context.Background(), h2, false)
	if err != nil {
		t.Fatalf("dialSession: %v", err)
	}
	defer conn.Close()

	// Make Start fail for sftp --stage while keeping bridge dial working via
	// a machine whose Transport fails stage SFTP after session creation.
	// Here clienttest.Transport.Start fails non-bridge commands (including sftp --stage).
	var warnStep Step
	obs := FuncObserver{
		OnStep: func(s Step) {
			if s.ID == "session.deferred_cleanup_failed" {
				warnStep = s
			}
		},
	}
	src := filepath.Join(t.TempDir(), "f.txt")
	if err := os.WriteFile(src, []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = eng2.startWithResources(context.Background(), conn, h2, client.NewArgs{Agent: "shell"}, &StartSessionResources{
		CopyItems: []client.CopyInItem{{LocalPath: src, GuestPath: "~/f.txt"}},
		CopyMax:   1024,
	}, StartSessionRequest{SkipRuntimeUpgrade: true}, obs)
	if err == nil {
		t.Fatal("expected startWithResources to fail when staging fails")
	}
	var ee *Error
	if !errors.As(err, &ee) {
		t.Fatalf("err = %T (%v), want *Error", err, err)
	}
	if !strings.Contains(ee.Message, "could not be removed") || !strings.Contains(ee.Message, "delete refused") || !strings.Contains(ee.Message, "box/") {
		t.Fatalf("cleanup failure error missing retained address or detail: %q", ee.Message)
	}
	if !strings.HasPrefix(ee.Try.FormatCLI(), brand.Name+" rm box/") {
		t.Fatalf("cleanup failure Try = %q, want %s rm box/<id>", ee.Try.FormatCLI(), brand.Name)
	}
	if warnStep.State != StepWarn || !strings.Contains(warnStep.Message, "box/") {
		t.Fatalf("expected deferred cleanup warning step, got %+v", warnStep)
	}
}

func TestMarkHostTrustedRefusesChangedTargetAndAvoidsConnHostRace(t *testing.T) {
	t.Parallel()

	t.Run("refuses saved SSH target swap before verify or trust", func(t *testing.T) {
		_, store := newIsolatedEngine(t)
		saved := client.Host{Name: "box", SSH: "new-target.example", Trusted: false}
		if err := store.SaveHosts(context.Background(), []client.Host{saved}); err != nil {
			t.Fatal(err)
		}
		var dialed []string
		eng := New(Deps{
			Store: store,
			Dial: func(_ context.Context, h client.Host, _ bool) (SessionConn, error) {
				dialed = append(dialed, h.SSH)
				return &stubConn{}, nil
			},
		})
		connected := client.Host{Name: "box", SSH: "old-target.example", Trusted: false}
		conn := &client.Conn{Host: connected}
		err := eng.markHostTrustedAfterPrompt(context.Background(), &connected, conn, NopObserver{})
		var ee *Error
		if !errors.As(err, &ee) || ee.Code != "host_changed" || ee.Kind != client.KindRefused {
			t.Fatalf("target swap err = %#v, want host_changed KindRefused", err)
		}
		if len(dialed) != 0 {
			t.Fatalf("verifyHostBeforeTrust dialed swapped target: %v", dialed)
		}
		if conn.IsHostTrusted() || connected.Trusted {
			t.Fatal("connection or host was marked trusted despite target change")
		}
		gotSaved, err := store.FindHost("box")
		if err != nil || gotSaved.Trusted {
			t.Fatalf("saved host = (%+v, %v), want Trusted=false", gotSaved, err)
		}
	})

	t.Run("refuses saved machine ID swap", func(t *testing.T) {
		_, store := newIsolatedEngine(t)
		saved := client.Host{Name: "box", Machine: &client.Machine{Provider: "docker", ID: "ctr-new"}}
		if err := store.SaveHosts(context.Background(), []client.Host{saved}); err != nil {
			t.Fatal(err)
		}
		eng := New(Deps{Store: store})
		connected := client.Host{Name: "box", Machine: &client.Machine{Provider: "docker", ID: "ctr-old"}}
		err := eng.markHostTrustedAfterPrompt(context.Background(), &connected, &client.Conn{Host: connected}, NopObserver{})
		var ee *Error
		if !errors.As(err, &ee) || ee.Code != "host_changed" {
			t.Fatalf("machine swap err = %#v, want host_changed", err)
		}
	})

	t.Run("marks live Conn trusted without racing concurrent Conn.Host readers", func(t *testing.T) {
		tr := &clienttest.Transport{Features: []string{"sandbox", "secrets"}}
		m := clienttest.NewMachine(client.MachineRunning, tr)
		eng, store := newIsolatedEngine(t, fakeEngineProvider{name: "fake", lc: m})
		h := client.Host{Name: "box", Trusted: false, Machine: &client.Machine{Provider: "fake", ID: "fake-1"}}
		if err := store.SaveHosts(context.Background(), []client.Host{h}); err != nil {
			t.Fatal(err)
		}
		conn, err := eng.dialSession(context.Background(), h, false)
		if err != nil {
			t.Fatalf("dialSession: %v", err)
		}
		defer conn.Close()
		cc := clientConnOf(conn)
		if cc == nil {
			t.Fatal("expected *client.Conn")
		}

		stop := make(chan struct{})
		readerDone := make(chan struct{})
		go func() {
			defer close(readerDone)
			for {
				select {
				case <-stop:
					return
				default:
					_ = cc.Host.Name
					_, _ = cc.Sessions(context.Background())
				}
			}
		}()

		if err := eng.markHostTrustedAfterPrompt(context.Background(), &h, conn, NopObserver{}); err != nil {
			close(stop)
			<-readerDone
			t.Fatalf("markHostTrustedAfterPrompt: %v", err)
		}
		close(stop)
		<-readerDone

		if !h.Trusted || !cc.IsHostTrusted() {
			t.Fatalf("trusted state after prompt = (h=%v, conn=%v), want both true", h.Trusted, cc.IsHostTrusted())
		}
		if err := cc.RequireSecrets(client.NewArgs{Secrets: map[string]api.Secret{"TOK": "val"}}); err != nil {
			t.Fatalf("RequireSecrets after MarkHostTrusted failed: %v", err)
		}
	})
}

func TestSessionRPCsUseEngineStoreContext(t *testing.T) {
	// Poison the process-global XDG_CONFIG_HOME with corrupt config.toml so any
	// call that drops e.clientCtx(ctx) and falls back to DefaultStore() fails
	// inside withPackageSettingsContext / LoadSettingsStrict.
	globalCfgDir := t.TempDir()
	brandDir := filepath.Join(globalCfgDir, brand.Name)
	if err := os.MkdirAll(brandDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(brandDir, "config.toml"), []byte("[[broken toml"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", globalCfgDir)

	tr := &clienttest.Transport{
		Features: []string{"sandbox", "secrets", api.FeatureSSHKey, api.FeatureSFTP, api.FeatureSeed, "spawn"},
		Answers: map[string]any{
			api.OpSessionStart: client.Session{ID: "cccc3333", Alive: true},
		},
	}
	m := clienttest.NewMachine(client.MachineRunning, tr)
	eng, store := newIsolatedEngine(t, fakeEngineProvider{name: "fake", lc: m})
	if err := os.MkdirAll(store.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store.SettingsPath(), []byte(`
[secrets.DEPLOY_KEY]
run = "echo key"
kind = "ssh-key"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	h := client.Host{Name: "box", Trusted: true, WallFloor: api.LevelProcess, Machine: &client.Machine{Provider: "fake", ID: "fake-1"}}
	conn, err := eng.dialSession(context.Background(), h, false)
	if err != nil {
		t.Fatalf("dialSession: %v", err)
	}
	defer conn.Close()

	// 1. CreateSession must pass e.clientCtx(ctx) to real *client.Conn.NewSession.
	if _, err := eng.CreateSession(context.Background(), CreateSessionRequest{
		Host:               h,
		Conn:               conn,
		Args:               client.NewArgs{Agent: "shell", Wall: api.LevelProcess, SSHKeys: []string{"DEPLOY_KEY"}},
		SkipRuntimeUpgrade: true,
	}, nil); err != nil {
		t.Fatalf("CreateSession leaked into DefaultStore: %v", err)
	}

	// 2. OpenShellSession (walled --in and unwalled) must pass e.clientCtx(ctx).
	if _, err := eng.OpenShellSession(context.Background(), OpenShellRequest{
		Host:         h,
		Conn:         conn,
		Target:       client.Session{ID: "aaaa1111", Wall: &api.WallInfo{Level: api.LevelProcess}, Alive: true},
		New:          true,
		SkipRemember: true,
	}, nil); err != nil {
		t.Fatalf("OpenShellSession(walled) leaked into DefaultStore: %v", err)
	}
	if _, err := eng.OpenShellSession(context.Background(), OpenShellRequest{
		Host:         h,
		Conn:         conn,
		Target:       client.Session{ID: "bbbb2222", Cwd: "/tmp", Alive: true},
		New:          true,
		SkipRemember: true,
	}, nil); err != nil {
		t.Fatalf("OpenShellSession(unwalled) leaked into DefaultStore: %v", err)
	}

	// 3. StartUnwalledSession must pass e.clientCtx(ctx).
	if _, err := eng.StartUnwalledSession(context.Background(), UnwalledSessionRequest{
		Host: h,
		Conn: conn,
		Args: client.NewArgs{Agent: "shell"},
	}, nil); err != nil {
		t.Fatalf("StartUnwalledSession leaked into DefaultStore: %v", err)
	}

	// 4. StartDeferred must validate secrets/SSH keys against engine Store, not DefaultStore.
	cc := clientConnOf(conn)
	if _, err := cc.StartDeferred(eng.clientCtx(context.Background()), api.SessionStartArgs{
		ID:      "cccc3333",
		Secrets: map[string]api.Secret{"TOK": "val"},
		SSHKeys: []string{"DEPLOY_KEY"},
	}); err != nil {
		t.Fatalf("StartDeferred with engine Store context failed: %v", err)
	}
}
