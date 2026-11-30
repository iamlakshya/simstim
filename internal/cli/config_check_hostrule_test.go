package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
)

func TestConfigCheckHostRulesValidation(t *testing.T) {
	hostsTOML := `
[[host]]
name = "mac1"
ssh = "mac1"

[[host]]
name = "mac2"
ssh = "mac2"

[[host]]
name = "nuc"
ssh = "nuc"
`

	t.Run("valid profile, org wildcard and exact repo host rules pass", func(t *testing.T) {
		hosttest.New(t)
		t.Chdir(t.TempDir())
		writeConfigFiles(t, `
[repos."github.com/acme/*"]
sandbox.host = ["mac1", "mac2"]
sandbox.secrets = ["ACME_GITHUB_TOKEN"]

[repos."github.com/acme/infra"]
sandbox.host = "mac2"

[profiles.review]
sandbox.host = "nuc"

[profiles.burst]
sandbox.host = "auto"

[secrets.ACME_GITHUB_TOKEN]
run = "echo tok"
on_hosts = ["mac1", "mac2"]
`, hostsTOML)
		out, errOut, code := runConfigCheckMain(t, "config", "check")
		if code != 0 || errOut != "" {
			t.Fatalf("config check failed: code=%d stdout=%q stderr=%q", code, out, errOut)
		}
	})

	t.Run("sandbox.host in all-sessions layer or lock fails with host_rule_layer", func(t *testing.T) {
		hosttest.New(t)
		t.Chdir(t.TempDir())
		writeConfigFiles(t, `
[sandbox]
host = "mac1"

[lock.sandbox]
host = ["mac1", "mac2"]
`, hostsTOML)
		jout, jerr, code := runConfigCheckMain(t, "config", "check", "--json")
		if code != 1 || jerr != "" {
			t.Fatalf("config check: code=%d stdout=%q stderr=%q", code, jout, jerr)
		}
		var rep configReport
		if err := json.Unmarshal([]byte(jout), &rep); err != nil {
			t.Fatal(err)
		}
		got := 0
		for _, f := range rep.Findings {
			if f.Code == "host_rule_layer" {
				got++
			}
		}
		if got != 2 {
			t.Fatalf("host_rule_layer count = %d, want 2: %+v", got, rep.Findings)
		}
	})

	t.Run("rule naming unsaved host fails with host_unknown", func(t *testing.T) {
		hosttest.New(t)
		t.Chdir(t.TempDir())
		writeConfigFiles(t, `
[repos."github.com/acme/*"]
sandbox.host = ["mac1", "mac3"]
`, hostsTOML)
		jout, _, code := runConfigCheckMain(t, "config", "check", "--json")
		if code != 1 {
			t.Fatalf("expected exit 1, got %d: %s", code, jout)
		}
		var rep configReport
		if err := json.Unmarshal([]byte(jout), &rep); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, f := range rep.Findings {
			if f.Code == "host_unknown" && strings.Contains(f.Message, "github.com/acme/*") && strings.Contains(f.Message, "mac3") {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected host_unknown finding for mac3, got %+v", rep.Findings)
		}
	})

	t.Run("invalid wildcard placement in repos fails with bad_value", func(t *testing.T) {
		hosttest.New(t)
		t.Chdir(t.TempDir())
		writeConfigFiles(t, `
[repos."github.com/*/api"]
sandbox.host = "mac1"
`, hostsTOML)
		jout, _, code := runConfigCheckMain(t, "config", "check", "--json")
		if code != 1 {
			t.Fatalf("expected exit 1, got %d: %s", code, jout)
		}
		var rep configReport
		if err := json.Unmarshal([]byte(jout), &rep); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, f := range rep.Findings {
			if f.Code == "bad_value" && strings.Contains(f.Message, `github.com/*/api`) {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected bad_value finding for invalid wildcard, got %+v", rep.Findings)
		}
	})

	t.Run("repo sandbox.toml setting sandbox.host fails config check with layer_key", func(t *testing.T) {
		hosttest.New(t)
		repoDir := t.TempDir()
		sbDir := filepath.Join(repoDir, "."+brand.Name)
		if err := os.MkdirAll(sbDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sbDir, "sandbox.toml"), []byte("[sandbox]\nhost = \"mac1\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Chdir(repoDir)
		writeConfigFiles(t, "", hostsTOML)

		jout, _, code := runConfigCheckMain(t, "config", "check", "--json")
		if code != 1 {
			t.Fatalf("expected exit 1, got %d: %s", code, jout)
		}
		var rep configReport
		if err := json.Unmarshal([]byte(jout), &rep); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, f := range rep.Findings {
			if f.Code == "layer_key" && strings.Contains(f.Message, "sandbox.host") {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected layer_key finding for repo sandbox.toml, got %+v", rep.Findings)
		}
	})

	t.Run("empty sandbox.host list in profile or repo fails with bad_value", func(t *testing.T) {
		hosttest.New(t)
		t.Chdir(t.TempDir())
		writeConfigFiles(t, `
[profiles.empty]
sandbox.host = []

[repos."github.com/acme/empty"]
sandbox.host = []
`, hostsTOML)
		jout, jerr, code := runConfigCheckMain(t, "config", "check", "--json")
		if code != 1 || jerr != "" {
			t.Fatalf("config check: code=%d stdout=%q stderr=%q", code, jout, jerr)
		}
		var rep configReport
		if err := json.Unmarshal([]byte(jout), &rep); err != nil {
			t.Fatal(err)
		}
		got := 0
		for _, f := range rep.Findings {
			if f.Code == "bad_value" && strings.Contains(f.Message, "sandbox.host list cannot be empty") {
				got++
			}
		}
		if got != 2 {
			t.Fatalf("empty list bad_value count = %d, want 2: %+v", got, rep.Findings)
		}
	})

	t.Run("empty sandbox.host in disallowed layers fails with host_rule_layer", func(t *testing.T) {
		hosttest.New(t)
		t.Chdir(t.TempDir())
		writeConfigFiles(t, `
[sandbox]
host = ""

[lock.sandbox]
host = []
`, hostsTOML+`
[host.sandbox]
host = []
`)
		jout, jerr, code := runConfigCheckMain(t, "config", "check", "--json")
		if code != 1 || jerr != "" {
			t.Fatalf("config check: code=%d stdout=%q stderr=%q", code, jout, jerr)
		}
		var rep configReport
		if err := json.Unmarshal([]byte(jout), &rep); err != nil {
			t.Fatal(err)
		}
		hostRuleLayer := 0
		layerKey := 0
		for _, f := range rep.Findings {
			switch f.Code {
			case "host_rule_layer":
				hostRuleLayer++
			case "layer_key":
				if strings.Contains(f.Message, "sandbox.host") {
					layerKey++
				}
			}
		}
		if hostRuleLayer != 2 || layerKey != 1 {
			t.Fatalf("empty disallowed counts = (host_rule_layer=%d, layer_key=%d), want (2, 1): %+v", hostRuleLayer, layerKey, rep.Findings)
		}
	})
}
