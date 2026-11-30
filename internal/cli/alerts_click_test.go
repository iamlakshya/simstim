package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/client"
)

func TestAlertsSetClickFlag(t *testing.T) {
	th := newTestHost(t)
	th.ch.Trusted = true
	if err := saveHost(context.Background(), th.ch); err != nil {
		t.Fatal(err)
	}

	orig := hostSSHClickURLFunc
	t.Cleanup(func() { hostSSHClickURLFunc = orig })

	// Omitting --click auto-populates the host's ssh:// link.
	hostSSHClickURLFunc = func(context.Context, client.Host) string { return "ssh://me@my-vps:2222" }
	out := ok(t, "host", "alerts", "set", "box", "--ntfy", "https://ntfy.example.com/topic")
	if !strings.Contains(out, "click ssh://me@my-vps:2222") {
		t.Errorf("auto click missing from output:\n%s", out)
	}

	// --click off suppresses the automatic link.
	out = ok(t, "host", "alerts", "set", "box", "--ntfy", "https://ntfy.example.com/topic", "--click", "off")
	if strings.Contains(out, "click ") {
		t.Errorf("--click off still set click:\n%s", out)
	}

	// Custom --click URI overrides the resolved SSH address and survives --json.
	out = ok(t, "host", "alerts", "set", "box", "--ntfy", "https://ntfy.example.com/topic", "--click", "ssh://phone@198.51.100.9:2200")
	if !strings.Contains(out, "click ssh://phone@198.51.100.9:2200") {
		t.Errorf("custom click missing from output:\n%s", out)
	}
	jsonOut := okJSON(t, "host", "alerts", "box", "--json")
	if !strings.Contains(jsonOut, `"click": "ssh://phone@198.51.100.9:2200"`) {
		t.Errorf("custom click missing from host alerts --json:\n%s", jsonOut)
	}

	// --click without --ntfy fails with usage error.
	fails(t, "--click needs --ntfy", "host", "alerts", "set", "box", "--command", "true", "--click", "ssh://me@my-vps")

	// --click auto fails with a Try hint when SSH config has no reachable address.
	hostSSHClickURLFunc = func(context.Context, client.Host) string { return "" }
	fails(t, "cannot build an ssh:// link", "host", "alerts", "set", "box", "--ntfy", "https://ntfy.example.com/topic", "--click", "auto")
}

func TestAlertsCleanClickHostText(t *testing.T) {
	info := client.AlertsInfo{
		Path:   "/home/dev/.config/alerts.toml",
		Exists: true,
		Config: &client.AlertsConfig{
			Events:  []string{"needs_input"},
			Delay:   "10s",
			MinTurn: "60s",
			Destinations: []client.AlertDestination{{
				Type:  "ntfy",
				URL:   "https://ntfy.sh/x",
				Click: "ssh://me@box" + hostile,
			}},
		},
	}
	var buf bytes.Buffer
	printAlerts(&buf, "box", info)
	out := buf.String()
	noHostBits(t, "host alerts click", out)
	if !strings.Contains(out, "click ssh://me@box]52;c;aGk=Allow this?") {
		t.Errorf("cleaned click missing:\n%s", out)
	}
	if info.Config.Destinations[0].Click != "ssh://me@box"+hostile {
		t.Error("printAlerts mutated info.Config.Destinations[0].Click")
	}
}
