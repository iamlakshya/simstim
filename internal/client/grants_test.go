package client

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestCheckSecretGrantMatrix(t *testing.T) {
	s := Settings{
		Secrets: map[string]any{
			"PLAIN_ANY": "echo a",
			"PLAIN_SCOPED": map[string]any{
				"run":      "echo b",
				"on_hosts": []any{"dev-a"},
			},
			"KEY_ANY": map[string]any{
				"run":  "echo k",
				"kind": "ssh-key",
			},
			"KEY_SCOPED": map[string]any{
				"run":      "echo k2",
				"kind":     "ssh-key",
				"on_hosts": []any{"dev-a"},
			},
		},
	}
	untrusted := Host{Name: "lab", Trusted: false}
	trusted := Host{Name: "own-box", Trusted: true}
	scopedUntrusted := Host{Name: "dev-a", Trusted: false}

	// Empty list always passes.
	if err := CheckSecretGrant(s, untrusted, nil); err != nil {
		t.Fatalf("empty names = %v", err)
	}

	// Untrusted host without on_hosts fails with UntrustedSecretError wrapping grant_refused.
	err := CheckSecretGrant(s, untrusted, []string{"PLAIN_ANY"})
	var ue *UserError
	var untrustedErr *UntrustedSecretError
	if !errors.As(err, &ue) || ue.Code != "grant_refused" || ue.Kind != KindRefused {
		t.Fatalf("untrusted plain = %#v, want grant_refused", err)
	}
	if !errors.As(err, &untrustedErr) || untrustedErr.Host != "lab" || !reflect.DeepEqual(untrustedErr.Secrets, []string{"PLAIN_ANY"}) {
		t.Fatalf("untrusted wrapper = %#v", untrustedErr)
	}
	if !strings.Contains(ue.Hint, "host set lab trusted=true") {
		t.Errorf("hint = %q, want host set lab trusted=true", ue.Hint)
	}

	// Trusted host without on_hosts passes.
	if err := CheckSecretGrant(s, trusted, []string{"PLAIN_ANY", "KEY_ANY"}); err != nil {
		t.Fatalf("trusted host = %v", err)
	}

	// Untrusted host explicitly listed in on_hosts passes.
	if err := CheckSecretGrant(s, scopedUntrusted, []string{"PLAIN_SCOPED", "KEY_SCOPED"}); err != nil {
		t.Fatalf("on_hosts match = %v", err)
	}

	// Trusted host NOT listed in on_hosts is refused with secret_not_here (plain UserError, NOT UntrustedSecretError).
	err = CheckSecretGrant(s, trusted, []string{"PLAIN_SCOPED"})
	if !errors.As(err, &ue) || ue.Code != "secret_not_here" || ue.Kind != KindRefused {
		t.Fatalf("trusted outside on_hosts = %#v, want secret_not_here", err)
	}
	if errors.As(err, &untrustedErr) {
		t.Fatalf("on_hosts refusal must not wrap UntrustedSecretError: %#v", err)
	}

	// Mixed list with an untrusted secret AND an on_hosts-blocked secret fails on on_hosts first
	// (never wraps UntrustedSecretError so interactive callers do not ask to trust uselessly).
	err = CheckSecretGrant(s, untrusted, []string{"PLAIN_ANY", "PLAIN_SCOPED"})
	if !errors.As(err, &ue) || ue.Code != "secret_not_here" || !strings.Contains(ue.Msg, "PLAIN_SCOPED") {
		t.Fatalf("mixed on_hosts + untrusted = %#v, want secret_not_here", err)
	}
	if errors.As(err, &untrustedErr) {
		t.Fatalf("mixed refusal with on_hosts mismatch must not wrap UntrustedSecretError: %#v", err)
	}

	// Fail-closed: unknown secret on untrusted host is still refused (e.g. direct Conn RPC check).
	err = CheckSecretGrant(Settings{}, untrusted, []string{"UNLISTED"})
	if !errors.As(err, &ue) || ue.Code != "grant_refused" || ue.Kind != KindRefused {
		t.Fatalf("unknown secret on untrusted = %#v, want grant_refused", err)
	}
}

func TestCheckAlertGrantAndURLCredentials(t *testing.T) {
	untrusted := Host{Name: "lab", Trusted: false}
	trusted := Host{Name: "own", Trusted: true}

	// Plain command and credential-free ntfy/webhook pass on untrusted host.
	clean := AlertsConfig{Destinations: []AlertDestination{
		{Type: "command", Run: "logger hi"},
		{Type: "ntfy", URL: "https://ntfy.example.com/topic"},
		{Type: "webhook", URL: "https://hooks.example.com/events", Format: "json"},
	}}
	if err := CheckAlertGrant(untrusted, clean, false); err != nil {
		t.Fatalf("clean alerts on untrusted = %v", err)
	}

	// Token command or Token field refused on untrusted, allowed on trusted.
	var ue *UserError
	if err := CheckAlertGrant(untrusted, clean, true); !errors.As(err, &ue) || ue.Code != "grant_refused" || ue.Kind != KindRefused {
		t.Fatalf("tokenCmd on untrusted = %#v, want grant_refused", err)
	}
	if err := CheckAlertGrant(trusted, clean, true); err != nil {
		t.Fatalf("tokenCmd on trusted = %v", err)
	}

	withToken := AlertsConfig{Destinations: []AlertDestination{{Type: "ntfy", URL: "https://ntfy.example.com/t", Token: "tk_123"}}}
	if err := CheckAlertGrant(untrusted, withToken, false); !errors.As(err, &ue) || ue.Code != "grant_refused" {
		t.Fatalf("Token on untrusted = %#v, want grant_refused", err)
	}

	// Credentialed URLs and auth headers refused on untrusted, allowed on trusted.
	credURLs := []string{
		"https://user:pass@ntfy.example.com/topic",
		"https://hooks.slack.com/services/T000/B000/SECRET",
		"https://hooks.slack-gov.com/services/T000/B000/SECRET",
		"https://discord.com/api/webhooks/12345/abcdef",
		"https://discordapp.com/api/webhooks/12345/abcdef",
		"https://hooks.example.com/notify?token=abc",
		"https://hooks.example.com/notify?api_key=abc",
		"https://hooks.example.com/notify?sig=abc",
		"https://hooks.example.com/notify?token=secret;extra=x",
		"https://hooks.example.com/notify?bad=%zz&token=secret",
		"https://[::1/malformed",
	}
	for _, u := range credURLs {
		if !AlertURLHasCredential(u) {
			t.Errorf("AlertURLHasCredential(%q) = false, want true", u)
		}
		cfg := AlertsConfig{Destinations: []AlertDestination{{Type: "webhook", URL: u}}}
		if err := CheckAlertGrant(untrusted, cfg, false); !errors.As(err, &ue) || ue.Code != "grant_refused" || ue.Kind != KindRefused {
			t.Errorf("CheckAlertGrant(untrusted, %q) = %#v, want grant_refused", u, err)
		}
		if err := CheckAlertGrant(trusted, cfg, false); err != nil {
			t.Errorf("CheckAlertGrant(trusted, %q) = %v, want nil", u, err)
		}
	}
	if !clickURLHasCredential("https://example.com/?api_key=abc;x=1") {
		t.Error("clickURLHasCredential with semicolon query = false, want true")
	}
	if err := CheckAlertGrant(untrusted, AlertsConfig{Destinations: []AlertDestination{{
		Type: "ntfy", URL: "https://ntfy.example.com/topic", Click: "https://example.com/?api_key=abc;x=1",
	}}}, false); !errors.As(err, &ue) || ue.Code != "grant_refused" {
		t.Fatalf("CheckAlertGrant(untrusted, malformed click query) = %#v, want grant_refused", err)
	}

	withAuthHeader := AlertsConfig{Destinations: []AlertDestination{{
		Type:    "webhook",
		URL:     "https://hooks.example.com/events",
		Headers: map[string]string{"Authorization": "Bearer secret"},
	}}}
	if err := CheckAlertGrant(untrusted, withAuthHeader, false); !errors.As(err, &ue) || ue.Code != "grant_refused" {
		t.Fatalf("auth header on untrusted = %#v, want grant_refused", err)
	}
	if err := CheckAlertGrant(trusted, withAuthHeader, false); err != nil {
		t.Fatalf("auth header on trusted = %v", err)
	}
}

func TestConnSecondChecksRefuseUntrusted(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	c := &Conn{
		Host:     Host{Name: "lab", Trusted: false},
		Features: []string{"secrets", "resume", "alerts", api.FeatureSeed, api.FeatureSSHKey},
		err:      errors.New("unexpected RPC call"),
	}
	var ue *UserError

	if _, err := c.NewSession(context.Background(), NewArgs{Name: "s", Secrets: map[string]api.Secret{"API_KEY": "val"}}); !errors.As(err, &ue) || ue.Code != "grant_refused" {
		t.Fatalf("Conn.NewSession(untrusted) = %#v, want grant_refused", err)
	}
	if _, err := c.StartDeferred(context.Background(), api.SessionStartArgs{ID: "abcd2345", Secrets: map[string]api.Secret{"API_KEY": "val"}}); !errors.As(err, &ue) || ue.Code != "grant_refused" {
		t.Fatalf("Conn.StartDeferred(untrusted) = %#v, want grant_refused", err)
	}
	if _, err := c.Resume(context.Background(), ResumeArgs{ID: "abcd2345", Secrets: map[string]api.Secret{"API_KEY": "val"}}); !errors.As(err, &ue) || ue.Code != "grant_refused" {
		t.Fatalf("Conn.Resume(untrusted) = %#v, want grant_refused", err)
	}
	if _, err := c.SetAlerts(context.Background(), AlertsConfig{
		Destinations: []AlertDestination{{Type: "ntfy", URL: "https://ntfy.example.com/t", Token: "tk"}},
	}, false); !errors.As(err, &ue) || ue.Code != "grant_refused" {
		t.Fatalf("Conn.SetAlerts(untrusted token) = %#v, want grant_refused", err)
	}
}

func TestRotateSecretsForHost(t *testing.T) {
	s := Settings{
		Secrets: map[string]any{
			"UNRELATED_KEY": "echo u",
			"SCOPED_LAB": map[string]any{
				"run":      "echo s",
				"on_hosts": []any{"lab"},
			},
			"SCOPED_OTHER": map[string]any{
				"run":      "echo o",
				"on_hosts": []any{"other"},
			},
			"GLOBAL_KEY": map[string]any{
				"run":  "echo gk",
				"kind": "ssh-key",
			},
			"SCOPED_KEY": map[string]any{
				"run":      "echo sk",
				"kind":     "ssh-key",
				"on_hosts": []any{"lab"},
			},
		},
	}
	s.Sandbox.SSHKeys = []string{"GLOBAL_KEY", "SCOPED_KEY"}

	// Untrusted host: gets h.Secrets, its own SSH keys, on_hosts matches, and
	// valid secret names from session records — NOT UNRELATED_KEY or GLOBAL_KEY.
	untrusted := Host{
		Name:    "lab",
		Trusted: false,
		Secrets: []string{"HOST_TOK"},
		Sandbox: &HostSandbox{SSHKeys: []string{"LOCAL_KEY"}},
	}
	sessions := []Session{
		{ID: "s1", Secrets: []string{"SESS_TOK", "BAD;INJECT\x1b[31m"}, SSHKeys: []string{"SESS_KEY"}},
	}
	got := RotateSecretsForHost(s, untrusted, sessions)
	want := []string{"HOST_TOK", "LOCAL_KEY", "SCOPED_KEY", "SCOPED_LAB", "SESS_KEY", "SESS_TOK"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("RotateSecretsForHost(untrusted) = %v, want %v", got, want)
	}

	// Trusted host with !GLOBAL_KEY excluded in host sandbox: does NOT list GLOBAL_KEY
	// or UNRELATED_KEY or SCOPED_OTHER.
	trusted := Host{
		Name:    "own",
		Trusted: true,
		Secrets: []string{"OWN_KEY"},
		Sandbox: &HostSandbox{SSHKeys: []string{"!GLOBAL_KEY"}},
	}
	got = RotateSecretsForHost(s, trusted, nil)
	want = []string{"OWN_KEY"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("RotateSecretsForHost(trusted) = %v, want %v", got, want)
	}

	// Host with nothing configured and no sessions returns empty.
	if got := RotateSecretsForHost(Settings{Secrets: map[string]any{"OTHER": "echo x"}}, Host{Name: "empty"}, nil); len(got) != 0 {
		t.Fatalf("RotateSecretsForHost(empty) = %v, want empty", got)
	}
}

func TestWriteWrapperSendEnvByTrust(t *testing.T) {
	sshDirs(t)
	wUntrusted, err := writeWrapper(Host{Name: "lab", SSH: "lab", Trusted: false})
	if err != nil {
		t.Fatal(err)
	}
	bUntrusted, err := os.ReadFile(wUntrusted)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(bUntrusted), "    SendEnv -*\n    SendEnv LANG LC_*\n") {
		t.Errorf("untrusted wrapper does not end with SendEnv reset:\n%s", bUntrusted)
	}

	wTrusted, err := writeWrapper(Host{Name: "own", SSH: "own", Trusted: true})
	if err != nil {
		t.Fatal(err)
	}
	bTrusted, err := os.ReadFile(wTrusted)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(bTrusted), "SendEnv") {
		t.Errorf("trusted wrapper should not override SendEnv:\n%s", bTrusted)
	}

	// setenvRisk refuses on untrusted and allows on trusted.
	h := Host{Name: "lab", SSH: "dev@lab", SSHConfig: filepath.Join("infra", "ssh_config"), Trusted: false}
	err = setenvRisk(h, map[string][]string{"setenv": {"FOO=bar"}})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "grant_refused" || ue.Kind != KindRefused || !strings.Contains(ue.Msg, "SetEnv FOO=bar") || !strings.Contains(ue.Hint, "host set lab trusted=true") {
		t.Fatalf("setenvRisk(untrusted) = %#v", err)
	}
	h.Trusted = true
	if err := setenvRisk(h, map[string][]string{"setenv": {"FOO=bar"}}); err != nil {
		t.Fatalf("setenvRisk(trusted) = %v, want nil", err)
	}
}

func TestCheckSecretGrantSessionMachine(t *testing.T) {
	s := Settings{
		Secrets: map[string]any{
			"PLAIN_KEY": "echo plain",
			"OTHER_HOST": map[string]any{
				"run":      "echo other",
				"on_hosts": []any{"my-vps"},
			},
			"ANTHROPIC_API_KEY": map[string]any{
				"run":      "echo claude-key",
				"on_hosts": []any{"e2b"},
			},
			"OPENAI_API_KEY": map[string]any{
				"run": "echo openai-key",
			},
			"SSH_E2B": map[string]any{
				"run":      "echo key",
				"kind":     SecretKindSSHKey,
				"on_hosts": []any{"e2b"},
			},
			"SSH_PLAIN": map[string]any{
				"run":  "echo key2",
				"kind": SecretKindSSHKey,
			},
		},
	}
	h := Host{
		Name:    "m-work",
		Trusted: false,
		Machine: &Machine{Provider: "e2b", ID: "sb-1", Session: "work"},
	}

	// Secret without on_hosts is refused with plain UserError (never UntrustedSecretError).
	err := CheckSecretGrant(s, h, []string{"PLAIN_KEY"})
	var ue *UserError
	var untrusted *UntrustedSecretError
	if !errors.As(err, &ue) || ue.Code != "grant_refused" || ue.Kind != KindRefused {
		t.Fatalf("CheckSecretGrant(PLAIN_KEY) = %#v, want grant_refused", err)
	}
	if errors.As(err, &untrusted) {
		t.Fatalf("session machine must not return UntrustedSecretError: %#v", err)
	}

	// Secret with on_hosts naming another host is refused with secret_not_here and hints "e2b".
	err = CheckSecretGrant(s, h, []string{"OTHER_HOST"})
	if !errors.As(err, &ue) || ue.Code != "secret_not_here" || !strings.Contains(ue.Hint, `"e2b"`) {
		t.Fatalf("CheckSecretGrant(OTHER_HOST) = %#v, want secret_not_here hinting e2b", err)
	}

	// Secrets and SSH keys with on_hosts = ["e2b"] are allowed.
	if err := CheckSecretGrant(s, h, []string{"ANTHROPIC_API_KEY", "SSH_E2B"}); err != nil {
		t.Fatalf("CheckSecretGrant(allowed) = %v", err)
	}

	// SSH key without on_hosts is refused.
	if err := CheckSecretGrant(s, h, []string{"SSH_PLAIN"}); !errors.As(err, &ue) || ue.Code != "grant_refused" {
		t.Fatalf("CheckSecretGrant(SSH_PLAIN) = %#v, want grant_refused", err)
	}

	// GatewaySecretNames auto-selects only secrets whose on_hosts allows e2b.
	if got := GatewaySecretNames(s, h, "claude", api.LevelGVisor, nil, nil); !reflect.DeepEqual(got, []string{"ANTHROPIC_API_KEY"}) {
		t.Fatalf("GatewaySecretNames(claude) = %v, want [ANTHROPIC_API_KEY]", got)
	}
	if got := GatewaySecretNames(s, h, "codex", api.LevelGVisor, nil, nil); len(got) != 0 {
		t.Fatalf("GatewaySecretNames(codex) = %v, want empty (OPENAI_API_KEY lacks e2b on_hosts)", got)
	}

	// Per-session machines stay out of `new auto` pools even with tier=shared.
	if ok, reason := h.InPool(true); ok || reason != "per-session machine" {
		t.Fatalf("h.InPool(true) = (%v, %q), want (false, per-session machine)", ok, reason)
	}

	// RotateSecretsForHost includes secrets allowed on e2b.
	if rot := RotateSecretsForHost(s, h, nil); !reflect.DeepEqual(rot, []string{"ANTHROPIC_API_KEY", "SSH_E2B"}) {
		t.Fatalf("RotateSecretsForHost = %v, want [ANTHROPIC_API_KEY SSH_E2B]", rot)
	}
}

func TestSecretNotHereMessageAndHint(t *testing.T) {
	s := Settings{
		Secrets: map[string]any{
			"ACME_GITHUB_TOKEN": map[string]any{
				"run":      "echo tok",
				"on_hosts": []any{"mac1", "mac2"},
			},
		},
	}
	err := CheckSecretGrant(s, Host{Name: "nuc", Trusted: true}, []string{"ACME_GITHUB_TOKEN"})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "secret_not_here" || ue.Kind != KindRefused {
		t.Fatalf("err = %#v, want secret_not_here (KindRefused)", err)
	}
	if ue.Msg != "ACME_GITHUB_TOKEN may go only to mac1 and mac2" {
		t.Errorf("msg = %q", ue.Msg)
	}
	if !strings.Contains(ue.Hint, "new mac1") || !strings.Contains(ue.Hint, "--set sandbox.secrets=!ACME_GITHUB_TOKEN") {
		t.Errorf("hint = %q", ue.Hint)
	}
}
