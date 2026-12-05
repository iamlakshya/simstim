package api

import (
	"strings"
	"testing"
)

func TestIsValidGitOID(t *testing.T) {
	tests := []struct {
		oid  string
		want bool
	}{
		{strings.Repeat("a", 40), true},
		{strings.Repeat("0123456789abcdefABCDEF", 1) + strings.Repeat("9", 18), true},
		{strings.Repeat("f", 64), true},
		{"", false},
		{strings.Repeat("a", 39), false},
		{strings.Repeat("a", 41), false},
		{strings.Repeat("a", 63), false},
		{strings.Repeat("a", 65), false},
		{strings.Repeat("a", 39) + "g", false},
		{strings.Repeat("a", 39) + " ", false},
	}
	for _, tc := range tests {
		if got := IsValidGitOID(tc.oid); got != tc.want {
			t.Errorf("IsValidGitOID(%q) = %v, want %v", tc.oid, got, tc.want)
		}
	}
}

func TestValidGitRefPathAndBundleRef(t *testing.T) {
	goodPaths := []string{"main", "feature/topic-1", "refs/heads/main", "refs/tags/v1.0"}
	for _, p := range goodPaths {
		if !ValidGitRefPath(p, 200) {
			t.Errorf("ValidGitRefPath(%q, 200) = false, want true", p)
		}
	}
	badPaths := []string{
		"", "/leading", "trailing/", "a//b", "a..b", "a@{b}", "a.", ".hidden",
		"sub/.hidden", "topic.lock", "a/b.lock/c", "has space", "a~b", "a^b",
		"a:b", "a?b", "a*b", "a[b", "a\\b", "a\x1bb", "a\u202eb", strings.Repeat("a", 201),
	}
	for _, p := range badPaths {
		if ValidGitRefPath(p, 200) {
			t.Errorf("ValidGitRefPath(%q, 200) = true, want false", p)
		}
	}
	if !ValidGitBundleRef("refs/heads/feature/ok") {
		t.Error("ValidGitBundleRef valid ref returned false")
	}
	for _, bad := range []string{"refs/", "heads/main", "refs/heads/topic.lock", "refs/heads/topic@{0}", "refs/heads/a\u202eb"} {
		if ValidGitBundleRef(bad) {
			t.Errorf("ValidGitBundleRef(%q) = true, want false", bad)
		}
	}
}
