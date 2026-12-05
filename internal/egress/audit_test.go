package egress

import (
	"bytes"
	"strings"
	"testing"
)

func TestRedactorPathTruncationAndUTF8(t *testing.T) {
	r := NewRedactor(map[string]string{
		"SHORT": "abc",
		"LONG":  "abcdef",
	})
	// Longer secret wins over shorter substring.
	if got := r.Path("/p/abcdef/x?token=abc#frag"); got != "/p/[LONG]/x" {
		t.Errorf("Path = %q, want /p/[LONG]/x", got)
	}
	// Truncates at valid UTF-8 boundary under 256 bytes.
	longPath := "/" + strings.Repeat("é", 200)
	got := r.Path(longPath)
	if len(got) > maxAuditPathBytes {
		t.Errorf("len(Path) = %d, want <= %d", len(got), maxAuditPathBytes)
	}
	if !bytes.Equal([]byte(got), []byte(strings.ToValidUTF8(got, ""))) {
		t.Error("truncated path split a UTF-8 rune")
	}
}
