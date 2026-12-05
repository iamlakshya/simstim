package client

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/iamlakshya/simstim/internal/api"
)

func generateTestEd25519PEM(t *testing.T) api.Secret {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "test-deploy")
	if err != nil {
		t.Fatalf("marshal ed25519: %v", err)
	}
	return api.Secret(pem.EncodeToMemory(block))
}

func generateTestRSAPEM(t *testing.T) api.Secret {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "test-rsa")
	if err != nil {
		t.Fatalf("marshal rsa: %v", err)
	}
	return api.Secret(pem.EncodeToMemory(block))
}

func generateTestEncryptedPEM(t *testing.T) api.Secret {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "encrypted", []byte("passphrase"))
	if err != nil {
		t.Fatalf("marshal encrypted ed25519: %v", err)
	}
	return api.Secret(pem.EncodeToMemory(block))
}

func TestMergeSSHKeyLayers(t *testing.T) {
	got, err := MergeSSHKeyLayers(
		[]string{"DEPLOY_A", "DEPLOY_B"},
		[]string{"!DEPLOY_B", "DEPLOY_C"},
		[]string{"DEPLOY_A", "DEPLOY_D"},
	)
	if err != nil {
		t.Fatalf("MergeSSHKeyLayers: %v", err)
	}
	want := []string{"DEPLOY_A", "DEPLOY_C", "DEPLOY_D"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("MergeSSHKeyLayers = %v, want %v", got, want)
	}

	if _, err := MergeSSHKeyLayers([]string{"bad-name"}); err == nil {
		t.Fatal("expected invalid SSH key name error")
	} else {
		var ue *UserError
		if !errors.As(err, &ue) || ue.Code != "bad_secret" {
			t.Fatalf("err = %v, want bad_secret", err)
		}
	}
}

func TestParseSecretConfigSSHKey(t *testing.T) {
	cfg, err := ParseSecretConfig("DEPLOY_KEY", map[string]any{
		"run":      "cat /tmp/deploy",
		"kind":     "ssh-key",
		"on_hosts": []any{"devbox"},
	})
	if err != nil {
		t.Fatalf("valid ssh-key secret config failed: %v", err)
	}
	if cfg.Kind != SecretKindSSHKey || cfg.Run != "cat /tmp/deploy" || !reflect.DeepEqual(cfg.OnHosts, []string{"devbox"}) {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}

	if _, err := ParseSecretConfig("BAD_KIND", map[string]any{
		"run":  "echo x",
		"kind": "pgp",
	}); err == nil || !strings.Contains(err.Error(), `kind must be "ssh-key"`) {
		t.Fatalf("invalid kind err = %v", err)
	}

	if _, err := ParseSecretConfig("SSH_WITH_HOSTS", map[string]any{
		"run":   "echo x",
		"kind":  "ssh-key",
		"hosts": []any{"api.example.com"},
	}); err == nil || !strings.Contains(err.Error(), "cannot set hosts, header, format or route") {
		t.Fatalf("ssh-key with hosts err = %v", err)
	}
}

func TestValidateSSHKeyNamesAndPlainSecretGuard(t *testing.T) {
	s := Settings{
		Secrets: map[string]any{
			"API_TOKEN": "echo tok",
			"DEPLOY_KEY": map[string]any{
				"run":  "echo key",
				"kind": "ssh-key",
			},
		},
	}
	if err := ValidateSSHKeyNames(s, []string{"DEPLOY_KEY"}); err != nil {
		t.Fatalf("ValidateSSHKeyNames(DEPLOY_KEY): %v", err)
	}
	err := ValidateSSHKeyNames(s, []string{"API_TOKEN"})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "ssh_key_kind" || ue.Kind != KindUsage ||
		ue.Msg != "API_TOKEN is not an SSH key" || !strings.Contains(ue.Hint, `kind = "ssh-key"`) {
		t.Fatalf("ValidateSSHKeyNames(API_TOKEN) = %#v, want ssh_key_kind", err)
	}
	err = ValidateSSHKeyNames(s, []string{"MISSING_KEY"})
	if !errors.As(err, &ue) || ue.Code != "secret_not_found" {
		t.Fatalf("ValidateSSHKeyNames(MISSING_KEY) = %#v, want secret_not_found", err)
	}

	err = CheckPlainSecretsNotSSHKeys(s, []string{"API_TOKEN", "DEPLOY_KEY"})
	if !errors.As(err, &ue) || ue.Code != "ssh_key_kind" {
		t.Fatalf("CheckPlainSecretsNotSSHKeys = %#v, want ssh_key_kind", err)
	}
	if err := CheckPlainSecretsNotSSHKeys(s, []string{"API_TOKEN"}); err != nil {
		t.Fatalf("CheckPlainSecretsNotSSHKeys(API_TOKEN): %v", err)
	}
}

func TestCheckSSHKeyGrant(t *testing.T) {
	s := Settings{
		Secrets: map[string]any{
			"DEPLOY_ANY": map[string]any{
				"run":  "echo key",
				"kind": "ssh-key",
			},
			"DEPLOY_SCOPED": map[string]any{
				"run":      "echo key",
				"kind":     "ssh-key",
				"on_hosts": []any{"dev-a"},
			},
		},
	}

	untrusted := Host{Name: "untrusted-box", Trusted: false}
	trusted := Host{Name: "trusted-box", Trusted: true}
	scopedUntrusted := Host{Name: "dev-a", Trusted: false}

	// Untrusted host without on_hosts is refused with grant_refused (exit 5).
	err := CheckSSHKeyGrant(s, untrusted, []string{"DEPLOY_ANY"})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "grant_refused" || ue.Kind != KindRefused {
		t.Fatalf("untrusted host err = %#v, want grant_refused (KindRefused)", err)
	}

	// Trusted host without on_hosts is allowed.
	if err := CheckSSHKeyGrant(s, trusted, []string{"DEPLOY_ANY"}); err != nil {
		t.Fatalf("trusted host err = %v, want nil", err)
	}

	// Host explicitly named in on_hosts is allowed even if Trusted is false.
	if err := CheckSSHKeyGrant(s, scopedUntrusted, []string{"DEPLOY_SCOPED"}); err != nil {
		t.Fatalf("on_hosts match err = %v, want nil", err)
	}

	// Trusted host NOT listed in on_hosts is refused with secret_not_here.
	err = CheckSSHKeyGrant(s, trusted, []string{"DEPLOY_SCOPED"})
	if !errors.As(err, &ue) || ue.Code != "secret_not_here" || ue.Kind != KindRefused {
		t.Fatalf("trusted host outside on_hosts err = %#v, want secret_not_here", err)
	}
}

func TestValidateSSHKeyMaterial(t *testing.T) {
	if err := ValidateSSHKeyMaterial("ED_KEY", generateTestEd25519PEM(t)); err != nil {
		t.Fatalf("valid ed25519 key rejected: %v", err)
	}
	if err := ValidateSSHKeyMaterial("RSA_KEY", generateTestRSAPEM(t)); err != nil {
		t.Fatalf("valid rsa key rejected: %v", err)
	}
	var ue *UserError
	err := ValidateSSHKeyMaterial("ENC_KEY", generateTestEncryptedPEM(t))
	if !errors.As(err, &ue) || ue.Code != "bad_ssh_key" || !strings.Contains(ue.Msg, "passphrase") {
		t.Fatalf("encrypted key err = %#v, want bad_ssh_key passphrase", err)
	}
	err = ValidateSSHKeyMaterial("BAD_KEY", api.Secret("not-a-private-key"))
	if !errors.As(err, &ue) || ue.Code != "bad_ssh_key" {
		t.Fatalf("garbage key err = %#v, want bad_ssh_key", err)
	}
}

func TestResolveSSHKeysAndResumeSecrets(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv("HOME", tmp)

	cfg := `
[sandbox]
ssh_keys = ["KEY_A", "KEY_B"]

[secrets.KEY_A]
run = "echo a"
kind = "ssh-key"

[secrets.KEY_B]
run = "echo b"
kind = "ssh-key"

[secrets.API_KEY]
run = "echo api"
`
	if err := os.MkdirAll(filepath.Dir(SettingsPath()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(SettingsPath(), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	s, warn := LoadSettingsChecked()
	if warn != "" {
		t.Fatalf("LoadSettingsChecked warn = %q", warn)
	}
	h := Host{
		Name:    "devbox",
		Trusted: true,
		Secrets: []string{"API_KEY"},
		Sandbox: &HostSandbox{SSHKeys: []string{"!KEY_B"}},
	}
	keys, err := ResolveSSHKeys(s, h, nil)
	if err != nil {
		t.Fatalf("ResolveSSHKeys: %v", err)
	}
	if !reflect.DeepEqual(keys, []string{"KEY_A"}) {
		t.Fatalf("ResolveSSHKeys = %v, want [KEY_A]", keys)
	}

	// ResumeSecrets includes configured SSHKeys and validates grants.
	sess := Session{
		Name:    "work",
		Secrets: []string{"API_KEY", "KEY_A"},
		SSHKeys: []string{"KEY_A"},
	}
	resNames, err := ResumeSecrets(h, sess, nil)
	if err != nil {
		t.Fatalf("ResumeSecrets(trusted): %v", err)
	}
	if !reflect.DeepEqual(resNames, []string{"API_KEY", "KEY_A"}) {
		t.Fatalf("ResumeSecrets = %v, want [API_KEY KEY_A]", resNames)
	}

	// Untrusted host refuses resume of SSH keys with grant_refused.
	untrusted := h
	untrusted.Trusted = false
	_, err = ResumeSecrets(untrusted, sess, nil)
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "grant_refused" || ue.Kind != KindRefused {
		t.Fatalf("ResumeSecrets(untrusted) = %#v, want grant_refused", err)
	}

	// Host row omitting an ssh-key secret from s.SSHKeys cannot steal it into
	// plain secrets even when passed in passed or listed in host.Secrets.
	downgradedRow := Session{
		Name:    "work",
		Secrets: []string{"API_KEY", "KEY_A"},
	}
	_, err = ResumeSecrets(untrusted, downgradedRow, []string{"KEY_A"})
	if !errors.As(err, &ue) || ue.Code != "ssh_key_kind" || ue.Kind != KindUsage {
		t.Fatalf("ResumeSecrets(omitted from s.SSHKeys, passed) = %#v, want ssh_key_kind", err)
	}
	hostWithKeyInPlainSecrets := untrusted
	hostWithKeyInPlainSecrets.Secrets = []string{"API_KEY", "KEY_A"}
	_, err = ResumeSecrets(hostWithKeyInPlainSecrets, downgradedRow, nil)
	if !errors.As(err, &ue) || ue.Code != "ssh_key_kind" || ue.Kind != KindUsage {
		t.Fatalf("ResumeSecrets(omitted from s.SSHKeys, host secrets) = %#v, want ssh_key_kind", err)
	}
}
