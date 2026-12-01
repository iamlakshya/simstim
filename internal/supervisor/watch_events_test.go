package supervisor

import (
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestFormatTargetHostPortAndIPv6WatchEvents(t *testing.T) {
	cases := []struct {
		host string
		port int
		want string
	}{
		{"example.com", 443, "example.com:443"},
		{"127.0.0.1", 8080, "127.0.0.1:8080"},
		{"2001:db8::1", 443, "[2001:db8::1]:443"},
		{"::1", 8443, "[::1]:8443"},
		{"2001:db8::1", 0, "2001:db8::1"},
	}
	for _, tc := range cases {
		if got := formatTargetHostPort(tc.host, tc.port); got != tc.want {
			t.Errorf("formatTargetHostPort(%q, %d) = %q, want %q", tc.host, tc.port, got, tc.want)
		}
	}

	home := testhome.TempDir(t, "ipv6-watch")
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", home)

	s := &Supervisor{
		id:  "abcd3456",
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		m:   &host.Manifest{ID: "abcd3456", Name: "ipv6-sess", Agent: host.AgentInfo{Kind: "shell"}},
	}

	s.emitEgressWatchEvent(egress.AuditEvent{
		Decision: "hold",
		Rule:     "held",
		Host:     "2001:db8::1",
		Port:     443,
		Why:      "unknown host",
	})
	s.handleSecretMisuseAudit(egress.AuditEvent{
		Rule: "secret_misuse",
		Host: "::1",
		Port: 8443,
	})

	raw, err := os.ReadFile(paths.EventsLog())
	if err != nil {
		t.Fatalf("read watch events log: %v", err)
	}
	body := string(raw)
	if !strings.Contains(body, "[2001:db8::1]:443") {
		t.Fatalf("egress watch event missing bracketed IPv6 target:\n%s", body)
	}
	if !strings.Contains(body, "[::1]:8443") {
		t.Fatalf("secret misuse watch event missing bracketed IPv6 target:\n%s", body)
	}
}
