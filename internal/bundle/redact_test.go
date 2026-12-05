package bundle

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/client"
)

func TestRedactTextScrubsHostUserHomeIPAndEmail(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	oldHost := hostname
	hostname = func() (string, error) { return "my-laptop.corp.local", nil }
	t.Cleanup(func() { hostname = oldHost })

	h := client.Host{Name: "prod-eu", SSH: "alice_ops@198.51.100.7"}
	info := client.HostInfo{Hostname: "prod-eu-01.internal.example", User: "alice_ops"}
	extra := HostValues(&h, &info)
	// Built at run time so no tracked file spells a real user's home folder (scripts/check-private.sh).
	aliceHome := "/home" + "/alice_ops"
	extra.Homes = append(extra.Homes, aliceHome)

	raw := strings.Join([]string{
		"### Diagnostics",
		"- Host: `prod-eu` (`prod-eu-01.internal.example`)",
		"- Laptop: `my-laptop.corp.local`",
		"- User: `alice_ops` at `" + aliceHome + "/.config/app`",
		"- Addr: 198.51.100.7 and box.example-tailnet.ts.net",
		"- Contact: alice@corp.example",
		"- Key: SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	}, "\n") + "\n"

	got, counts, notes := RedactText(context.Background(), raw, extra)
	if len(notes) != 0 {
		t.Errorf("unexpected redaction notes: %v", notes)
	}
	if len(counts) == 0 {
		t.Fatal("expected non-empty replacement counts")
	}
	for _, leaked := range []string{
		"prod-eu", "prod-eu-01", "my-laptop", "alice_ops",
		aliceHome, "198.51.100.7", "example-tailnet.ts.net",
		"alice@corp.example", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	} {
		if strings.Contains(got, leaked) {
			t.Errorf("redacted output leaked %q:\n%s", leaked, got)
		}
	}
	for _, placeholder := range []string{"<host-1>", "<laptop>", "<user>", "~", "<addr-1>", "<email>", "<fingerprint>"} {
		if !strings.Contains(got, placeholder) {
			t.Errorf("redacted output missing %q:\n%s", placeholder, got)
		}
	}
}

func TestOmitLeakingLinesFallback(t *testing.T) {
	s := NewScrubber(Values{Hosts: []string{"secret-box"}})
	// Simulate an un-scrubbed line reaching the post-check fallback.
	out, notes := omitLeakingLines(s, []byte("ok line\nleaked secret-box here\nanother ok line\n"), nil)
	got := string(out)
	if strings.Contains(got, "secret-box") {
		t.Fatalf("fallback leaked secret-box:\n%s", got)
	}
	if !strings.Contains(got, "ok line") || !strings.Contains(got, "another ok line") || !strings.Contains(got, "line omitted by redaction check") {
		t.Fatalf("unexpected fallback output:\n%s", got)
	}
	if len(notes) == 0 {
		t.Error("expected a note when a line was omitted")
	}
}

func TestRedactTextScrubsExtraLiteralSecrets(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	secret := "opaque-passphrase-9942-no-known-token-prefix"
	raw := "config line with secret=" + secret + " inside\n"

	got, counts, notes := RedactText(context.Background(), raw, Values{Secrets: []string{secret}})
	if len(notes) != 0 {
		t.Fatalf("unexpected notes: %v", notes)
	}
	if strings.Contains(got, secret) {
		t.Fatalf("RedactText leaked extra.Secrets value:\n%s", got)
	}
	if !strings.Contains(got, "<secret>") {
		t.Fatalf("RedactText did not replace secret with placeholder:\n%s", got)
	}
	foundSecretCount := false
	for _, c := range counts {
		if c.Kind == KindSecret && c.N > 0 {
			foundSecretCount = true
		}
	}
	if !foundSecretCount {
		t.Fatalf("counts = %+v, want positive %q count", counts, KindSecret)
	}
}

func TestCollectConfigValuesReportsLoadHostsFailure(t *testing.T) {
	cfg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfg)
	dir := client.ConfigDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "hosts.toml"), []byte("not valid = [toml\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var vals Values
	notes := collectConfigValues(context.Background(), &vals)
	if len(notes) == 0 {
		t.Fatal("expected a visible note when hosts.toml cannot be loaded")
	}
	if !strings.Contains(notes[0], "hosts.toml") || !strings.Contains(notes[0], "may not be replaced") {
		t.Fatalf("unexpected note: %q", notes[0])
	}
}
