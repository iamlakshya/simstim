package image

import (
	"strings"
	"testing"
)

func TestReviewRulesEmbedded(t *testing.T) {
	rules, err := ReviewRules()
	if err != nil {
		t.Fatalf("ReviewRules: %v", err)
	}
	if len(rules) < 8 {
		t.Fatalf("expected at least 8 embedded review rules, got %d", len(rules))
	}
	for _, r := range rules {
		if r.ID == "" || r.Category == "" || r.Reason == "" {
			t.Errorf("rule missing required fields: %+v", r)
		}
		if !strings.HasPrefix(r.Source, "https://") {
			t.Errorf("rule %q must cite an https:// source URL, got %q", r.ID, r.Source)
		}
	}
}

func TestMatchReviewChanges(t *testing.T) {
	changes := []string{
		"/etc/myapp.conf",
		"/etc/profile",
		"/etc/profile.d/tools.sh",
		"/etc/bash.bashrc",
		"/etc/zsh/zshenv",
		"/home/agent/.bashrc",
		"/root/.zprofile",
		"/etc/gitconfig",
		"/home/agent/.gitconfig",
		"/usr/share/git-core/templates/hooks/post-checkout",
		"/usr/local/bin/mytool",
		"/home/agent/.local/bin/helper",
		"/opt/custom/bin/runner",
		"/etc/systemd/system/backdoor.service",
		"/etc/cron.d/nightly",
		"/etc/ld.so.preload",
		"/etc/ld.so.conf.d/extra.conf",
		"/usr/local/libexec/suid-helper",
	}
	setuid := map[string]bool{
		"/usr/local/libexec/suid-helper": true,
		"/usr/bin/passwd":                true, // unchanged base-image setuid must not be flagged
	}
	flagged, err := MatchReviewChanges(changes, setuid, "/home/agent", []string{"/opt/custom/bin"})
	if err != nil {
		t.Fatalf("MatchReviewChanges: %v", err)
	}
	gotByPath := map[string]string{}
	for _, f := range flagged {
		gotByPath[f.Path] = f.Category
	}
	if _, ok := gotByPath["/etc/myapp.conf"]; ok {
		t.Errorf("benign /etc/myapp.conf should not be flagged")
	}
	if _, ok := gotByPath["/usr/bin/passwd"]; ok {
		t.Errorf("unchanged base-image setuid /usr/bin/passwd should not be flagged")
	}
	want := map[string]string{
		"/etc/profile":            "shell",
		"/etc/profile.d/tools.sh": "shell",
		"/etc/bash.bashrc":        "shell",
		"/etc/zsh/zshenv":         "shell",
		"/home/agent/.bashrc":     "shell",
		"/root/.zprofile":         "shell",
		"/etc/gitconfig":          "git",
		"/home/agent/.gitconfig":  "git",
		"/usr/share/git-core/templates/hooks/post-checkout": "git",
		"/usr/local/bin/mytool":                             "path",
		"/home/agent/.local/bin/helper":                     "path",
		"/opt/custom/bin/runner":                            "path",
		"/etc/systemd/system/backdoor.service":              "systemd",
		"/etc/cron.d/nightly":                               "cron",
		"/etc/ld.so.preload":                                "loader",
		"/etc/ld.so.conf.d/extra.conf":                      "loader",
		"/usr/local/libexec/suid-helper":                    "setuid",
	}
	for p, wantCat := range want {
		if gotCat, ok := gotByPath[p]; !ok || gotCat != wantCat {
			t.Errorf("flagged[%q] = %q (ok=%v), want %q", p, gotCat, ok, wantCat)
		}
	}
}
