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
