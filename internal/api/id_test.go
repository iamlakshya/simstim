package api

import (
	"strings"
	"testing"
)

func TestValidSessionID(t *testing.T) {
	for id, want := range map[string]bool{
		"andvnnie": true, "a": true, "abcdefghijklmnopqrstuvwxyz234567": true,
		"": false, "s1": false, "n001": false, "ABC": false, "ab-cd": false, "ab\u200bcd": false,
		strings.Repeat("a", 33): false,
	} {
		if got := ValidSessionID(id); got != want {
			t.Errorf("ValidSessionID(%q) = %v, want %v", id, got, want)
		}
	}
}

func TestNewSessionIDAlwaysLooksLikeID(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		id := NewSessionID()
		if !ValidSessionID(id) || !LooksLikeID(id) {
			t.Fatalf("NewSessionID() = %q, want a valid ID with a digit", id)
		}
		seen[id] = true
	}
	if len(seen) < 190 {
		t.Errorf("200 IDs had only %d distinct values", len(seen))
	}
}

func TestLooksLikeID(t *testing.T) {
	for _, yes := range []string{"abcd2345", "22222222", "aaaaaaa7", "z2bcdefg"} {
		if !LooksLikeID(yes) {
			t.Errorf("LooksLikeID(%q) = false, want true", yes)
		}
	}
	for _, no := range []string{"frontend", "abcd234", "abcd23456", "abcd-234", "ABCD2345", "abcd2348", "abcd2341", "abcd2340", "auth-fix", ""} {
		if LooksLikeID(no) {
			t.Errorf("LooksLikeID(%q) = true, want false", no)
		}
	}
}

func TestCheckName(t *testing.T) {
	for _, okName := range []string{"", "frontend", "auth-fix", "abcd-2345", strings.Repeat("a", SessionNameMax), strings.Repeat("é", SessionNameMax)} {
		if msg, hint, ok := CheckName(okName); !ok {
			t.Errorf("CheckName(%q) failed: %q / %q", okName, msg, hint)
		}
	}
	if msg, hint, ok := CheckName("  abcd2345  "); ok || !strings.Contains(msg, "session ID") || !strings.Contains(hint, "abcd-2345") {
		t.Errorf("CheckName(ID-like) = %q, %q, %v", msg, hint, ok)
	}
	if msg, hint, ok := CheckName(strings.Repeat("a", SessionNameMax+1)); ok || !strings.Contains(msg, "64") || hint == "" {
		t.Errorf("CheckName(too long) = %q, %q, %v", msg, hint, ok)
	}
}

func TestMatchSession(t *testing.T) {
	list := []SessionInfo{
		{ID: "zzzz2222", Name: "abcd2345"},
		{ID: "abcd2346", Name: "frontend"},
		{ID: "efgh2347", Name: "dup"},
		{ID: "ijkl2348", Name: "dup"},
	}
	if got, _, ok := MatchSession(list, "abcd2345"); ok || got.ID != "" {
		t.Fatalf("ID-like ref matched name: %+v, ok=%v", got, ok)
	}
	if got, _, ok := MatchSession(list, "zzzz2222"); !ok || got.ID != "zzzz2222" {
		t.Fatalf("exact ID match = %+v, ok=%v", got, ok)
	}
	if got, _, ok := MatchSession(list, "frontend"); !ok || got.ID != "abcd2346" {
		t.Fatalf("unique name match = %+v, ok=%v", got, ok)
	}
	if _, matches, ok := MatchSession(list, "dup"); ok || len(matches) != 2 {
		t.Fatalf("ambiguous match = %+v, ok=%v, want 2 matches", matches, ok)
	} else if addrs := SessionAddresses("my-vps", matches); strings.Join(addrs, ", ") != "my-vps/efgh2347, my-vps/ijkl2348" {
		t.Fatalf("SessionAddresses = %v", addrs)
	}
}
