package host

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/redact"
)

func TestSetupLogRedactsBeforeTruncatingAndOmitsOversizedLines(t *testing.T) {
	outsideSessionForTest(t)
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(root, "run"))

	const id = "setred01"
	const secret = "SECRET_TOKEN_XYZ_1234567890"
	rules := []redact.Rule{{Needle: []byte(secret), With: []byte("[REDACTED:API_KEY]")}}
	h := &Holder{id: id, log: slog.New(slog.DiscardHandler)}
	sink := h.newSetupLogSink(rules)

	// 1. Secret straddling the 500-rune display cap must be redacted BEFORE truncation.
	straddle := strings.Repeat("a", maxSetupLineRunes-10) + secret + "\n"
	sink.write([]byte(straddle))

	// 2. Oversized logical line exceeding maxSetupPartialBytes must be omitted
	// rather than keeping a partial prefix that could split a secret.
	oversized := strings.Repeat("b", maxSetupPartialBytes-8) + secret + "\n"
	sink.write([]byte(oversized))

	// 3. Oversized trailing line without newline flushed by close() must also be omitted.
	oversizedEOF := strings.Repeat("c", maxSetupPartialBytes-8) + secret
	sink.write([]byte(oversizedEOF))
	sink.close()

	raw, err := os.ReadFile(paths.SetupLog(id))
	if err != nil {
		t.Fatalf("read setup.log: %v", err)
	}
	got := string(raw)
	if strings.Contains(got, "SECRET_TOK") || strings.Contains(got, secret) {
		t.Fatalf("setup.log leaked secret or secret prefix:\n%s", got)
	}
	if !strings.Contains(got, "[REDACTED") {
		t.Fatalf("expected redaction marker in setup.log:\n%s", got)
	}
	if count := strings.Count(got, oversizedSetupLineNotice); count != 2 {
		t.Fatalf("oversized line notices = %d, want 2:\n%s", count, got)
	}
}
