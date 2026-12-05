package api

import "testing"

func TestCheckSlug(t *testing.T) {
	cases := map[string]string{
		"ssh":                  "ssh",
		"config.toml":          "config-toml",
		"Ghostty terminfo":     "ghostty-terminfo",
		"ANTHROPIC_API_KEY":    "anthropic-api-key",
		"CVE-2024-1086":        "cve-2024-1086",
		"  multiple   spaces!": "multiple-spaces",
		"---":                  "",
	}
	for in, want := range cases {
		if got := CheckSlug(in); got != want {
			t.Errorf("CheckSlug(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDefaultCheckID(t *testing.T) {
	if got := DefaultCheckID(Check{ID: "agent-memory-claude", Name: "Claude Code memory"}); got != "agent-memory-claude" {
		t.Errorf("explicit ID = %q, want agent-memory-claude", got)
	}
	if got := DefaultCheckID(Check{Name: "runtime pin", Detail: "cloud-hypervisor 55.0: 10 days old"}); got != "runtime-pin-cloud-hypervisor" {
		t.Errorf("legacy runtime pin = %q, want runtime-pin-cloud-hypervisor", got)
	}
	if got := DefaultCheckID(Check{Name: "advisory", Detail: "running sessions match known advisories: app (ADV-1)"}); got != "session-advisory" {
		t.Errorf("legacy session advisory = %q, want session-advisory", got)
	}
	if got := DefaultCheckID(Check{Name: "advisory", Detail: "cloud-hypervisor 40.0 matches advisory"}); got != "runtime-advisory" {
		t.Errorf("legacy runtime advisory = %q, want runtime-advisory", got)
	}
	if got := DefaultCheckID(Check{Name: "systemd user manager"}); got != "systemd-user-manager" {
		t.Errorf("systemd user manager = %q, want systemd-user-manager", got)
	}
}
