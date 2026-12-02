package api

import (
	"strings"
	"testing"
)

func TestCheckKeepPath(t *testing.T) {
	for _, ok := range []string{".bash_history", ".zsh_history", ".local/share/fish/fish_history", ".psql_history"} {
		got, err := CheckKeepPath(ok)
		if err != nil || got != ok {
			t.Errorf("CheckKeepPath(%q) = %q, %v; want %q, nil", ok, got, err, ok)
		}
	}
	for _, bad := range []string{
		"", " ", ".bashrc", "./.bashrc", ".profile", ".bash_profile", ".bash_login", ".bash_logout",
		".zshrc", ".zprofile", ".zshenv", ".zlogin", ".zlogout", ".kshrc", ".cshrc", ".tcshrc", ".login",
		".config/fish/config.fish", ".config/fish/conf.d/evil.fish",
		"/etc/passwd", "../secret", "~/.bash_history", ".foo/", "a\nb",
	} {
		if got, err := CheckKeepPath(bad); err == nil {
			t.Errorf("CheckKeepPath(%q) succeeded with %q, want error", bad, got)
		}
	}
	// Verify error mentions startup file for .bashrc.
	if _, err := CheckKeepPath(".bashrc"); err == nil || !strings.Contains(err.Error(), ".bashrc") {
		t.Errorf("err = %v", err)
	}
}
