package microvm

import (
	"strings"
	"testing"
)

func TestSessionIDFromOpenArg(t *testing.T) {
	if got, err := SessionIDFromOpenArg("chv", "abc23456"); err != nil || got != "abc23456" {
		t.Fatalf("bare ID = (%q, %v), want abc23456", got, err)
	}
	if got, err := SessionIDFromOpenArg("chv", "/var/lib/state/sessions/abc23456/"); err != nil || got != "abc23456" {
		t.Fatalf("sessionDir = (%q, %v), want abc23456", got, err)
	}
	for _, bad := range []string{"", "   ", ".", "..", "/", "bad-id", "UPPERCASE", "abc12345", "/tmp/bad_id"} {
		if _, err := SessionIDFromOpenArg("chv", bad); err == nil || !strings.Contains(err.Error(), "Try:") {
			t.Errorf("SessionIDFromOpenArg(%q) = %v, want error with Try hint", bad, err)
		}
	}
}
