package sandbox

import (
	"bytes"
	"strings"
	"testing"
)

func TestSanitizeMirrorHomeFileDataStripsNestedAndArrayCredentials(t *testing.T) {
	raw := `
model = "o3"
openai_api_key = "sk-top-level-secret"
refresh_token = "rt-top-secret"

[model_providers.custom]
name = "custom"
api_key = "sk-nested-table-secret"
bearer_token = "bt-nested-secret"

[[mcp_servers]]
name = "docs"
experimental_bearer_token = "bt-array-table-secret"
access_token = "at-array-table-secret"
url = "https://docs.example.com"
`
	out, err := SanitizeMirrorHomeFileData(".codex/config.toml", []byte(raw))
	if err != nil {
		t.Fatalf("SanitizeMirrorHomeFileData: %v", err)
	}
	text := string(out)
	for _, secret := range []string{
		"sk-top-level-secret",
		"rt-top-secret",
		"sk-nested-table-secret",
		"bt-nested-secret",
		"bt-array-table-secret",
		"at-array-table-secret",
	} {
		if strings.Contains(text, secret) {
			t.Errorf("sanitized TOML leaked %q:\n%s", secret, text)
		}
	}
	for _, keep := range []string{"o3", "custom", "https://docs.example.com"} {
		if !strings.Contains(text, keep) {
			t.Errorf("sanitized TOML dropped non-secret %q:\n%s", keep, text)
		}
	}

	// Non-TOML files pass through unchanged.
	plain := []byte(`{"theme":"dark"}`)
	same, err := SanitizeMirrorHomeFileData(".claude/settings.json", plain)
	if err != nil || !bytes.Equal(same, plain) {
		t.Fatalf("non-TOML file = (%q, %v)", same, err)
	}

	// Malformed TOML is refused rather than passed through unstripped.
	if _, err := SanitizeMirrorHomeFileData(".codex/config.toml", []byte("openai_api_key = [broken")); err == nil {
		t.Fatal("expected malformed TOML to be refused")
	}
}
