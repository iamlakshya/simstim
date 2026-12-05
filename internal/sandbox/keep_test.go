package sandbox

import (
	"strings"
	"testing"
)

func TestCheckKeepPathRefusesShellAndAgentPaths(t *testing.T) {
	for _, ok := range []string{".bash_history", ".zsh_history", ".psql_history"} {
		got, err := CheckKeepPath(ok)
		if err != nil || got != ok {
			t.Errorf("CheckKeepPath(%q) = (%q, %v), want (%q, nil)", ok, got, err, ok)
		}
	}
	for _, bad := range []string{
		".bashrc",
		".zlogin",
		".config/fish/config.fish",
		".config/fish/conf.d/evil.fish",
		".claude/settings.json",
		".claude/settings.local.json",
	} {
		if got, err := CheckKeepPath(bad); err == nil {
			t.Errorf("CheckKeepPath(%q) = %q, want error", bad, got)
		}
	}
	if _, err := CheckKeepPath(".claude/settings.json"); err == nil || !strings.Contains(err.Error(), ".claude/settings.json") {
		t.Errorf("CheckKeepPath(.claude/settings.json) err = %v", err)
	}
}

func TestOverlapsRefusedPersistPath(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{".bashrc", true},
		{".config", true},
		{".config/fish", true},
		{".config/fish/conf.d/evil.fish", true},
		{".claude", true},
		{".claude/settings.json", true},
		{".claude/settings.local.json", true},
		{".claude/projects", false},
		{".local/share/opencode", false},
	} {
		_, got := OverlapsRefusedPersistPath(tc.in)
		if got != tc.want {
			t.Errorf("OverlapsRefusedPersistPath(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
