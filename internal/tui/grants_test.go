package tui

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/client"
)

func TestLauncherRefusesSecretsOnUntrustedHost(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	hs := home(t, 80, 24)
	h := hs.m.hostByName("atlas-dev")
	h.host.Trusted = false
	h.host.Secrets = []string{"ANTHROPIC_API_KEY"}
	hs.key("n", "enter")

	// Grant gate stops before Secrets() or NewSession() is called.
	if calls := hs.be.callList(); slices.ContainsFunc(calls, func(c string) bool {
		return strings.HasPrefix(c, "secrets ") || strings.HasPrefix(c, "new atlas-dev")
	}) {
		t.Fatalf("untrusted host called backend secrets/new: %q", calls)
	}
	p := hs.m.prompt
	if p == nil || p.err == nil {
		t.Fatalf("expected grant error on prompt, got %+v", p)
	}
	var ue *client.UserError
	if !errors.As(p.err, &ue) || ue.Code != "grant_refused" {
		t.Fatalf("prompt err = %#v, want grant_refused", p.err)
	}
}

func TestRealBackendSecretsEnforceGrantGateBeforeRunningCommand(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	sentinel := filepath.Join(t.TempDir(), "ran")
	cfg := "[secrets]\nAPI_KEY = \"touch '" + sentinel + "'; echo val\"\n"
	if err := os.MkdirAll(filepath.Dir(client.SettingsPath()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(client.SettingsPath(), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	be := realBackend{}
	untrusted := client.Host{Name: "lab", Trusted: false, Secrets: []string{"API_KEY"}}
	var ue *client.UserError

	if _, err := be.Secrets(context.Background(), untrusted); !errors.As(err, &ue) || ue.Code != "grant_refused" {
		t.Fatalf("realBackend.Secrets(untrusted) = %#v, want grant_refused", err)
	}
	if _, err := be.SessionSecrets(context.Background(), untrusted, []string{"API_KEY"}); !errors.As(err, &ue) || ue.Code != "grant_refused" {
		t.Fatalf("realBackend.SessionSecrets(untrusted) = %#v, want grant_refused", err)
	}
	if _, err := os.Stat(sentinel); err == nil {
		t.Fatal("realBackend ran secret command despite grant refusal")
	}

	trusted := untrusted
	trusted.Trusted = true
	got, err := be.Secrets(context.Background(), trusted)
	if err != nil || string(got["API_KEY"]) != "val" {
		t.Fatalf("realBackend.Secrets(trusted) = %v, %v", got, err)
	}
}
