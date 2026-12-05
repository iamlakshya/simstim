package cli

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
)

func TestHostDefaultCommand(t *testing.T) {
	hosttest.New(t)
	t.Setenv(client.DefaultHostEnv(), "")
	if err := client.SaveHosts(context.Background(), []client.Host{
		{Name: "alpha", SSH: "dev@alpha"},
		{Name: "beta", SSH: "dev@beta"},
		{Name: "lab", SSH: "dev@lab", Labels: map[string]string{"tier": "shared"}},
	}); err != nil {
		t.Fatal(err)
	}

	// Unset initially.
	out, errOut, code := mainRun(t, "host", "default")
	if code != 0 || errOut != "" || !strings.Contains(out, "No default host set.") {
		t.Fatalf("host default (empty): code=%d out=%q err=%q", code, out, errOut)
	}

	// Set valid default.
	out, errOut, code = mainRun(t, "host", "default", "beta")
	if code != 0 || out != "" || !strings.Contains(errOut, "Default host set to beta.") {
		t.Fatalf("host default beta: code=%d out=%q err=%q", code, out, errOut)
	}
	out, errOut, code = mainRun(t, "host", "default")
	if code != 0 || errOut != "" || strings.TrimSpace(out) != "beta" {
		t.Fatalf("host default (show): code=%d out=%q err=%q", code, out, errOut)
	}

	// JSON output with env override.
	t.Setenv(client.DefaultHostEnv(), "alpha")
	out, errOut, code = mainRun(t, "host", "default", "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("host default --json: code=%d out=%q err=%q", code, out, errOut)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["default_host"] != "alpha" || doc["source"] != "env" || doc["env"] != client.DefaultHostEnv() {
		t.Fatalf("host default --json = %+v", doc)
	}
	t.Setenv(client.DefaultHostEnv(), "")

	// Shared host refused with exit 5.
	got, code := lineErr(t, "host", "default", "lab")
	if code != 5 || !strings.Contains(got, "lab is a shared host, so it cannot be the default") {
		t.Fatalf("host default shared: code=%d\n%s", code, got)
	}

	// Unknown host fails with exit 3.
	got, code = lineErr(t, "host", "default", "ghost")
	if code != 3 || !strings.Contains(got, `no host named "ghost"`) {
		t.Fatalf("host default ghost: code=%d\n%s", code, got)
	}

	// --clear with arg fails with exit 2.
	got, code = lineErr(t, "host", "default", "--clear", "alpha")
	if code != 2 || !strings.Contains(got, "--clear cannot be combined") {
		t.Fatalf("host default --clear alpha: code=%d\n%s", code, got)
	}

	// Set auto default.
	out, errOut, code = mainRun(t, "host", "default", "auto")
	if code != 0 || out != "" || !strings.Contains(errOut, "Default host set to auto.") {
		t.Fatalf("host default auto: code=%d out=%q err=%q", code, out, errOut)
	}
	out, errOut, code = mainRun(t, "host", "default")
	if code != 0 || errOut != "" || strings.TrimSpace(out) != "auto" {
		t.Fatalf("host default (show auto): code=%d out=%q err=%q", code, out, errOut)
	}

	// --clear unsets default.
	out, errOut, code = mainRun(t, "host", "default", "--clear")
	if code != 0 || out != "" || !strings.Contains(errOut, "Cleared the default host.") {
		t.Fatalf("host default --clear: code=%d out=%q err=%q", code, out, errOut)
	}
	if def, err := client.LoadDefaultHost(); err != nil || def != "" {
		t.Fatalf("LoadDefaultHost() = %q, %v; want empty", def, err)
	}
}

func TestHostAddRefusesReservedNames(t *testing.T) {
	hosttest.New(t)
	got, code := lineErr(t, "host", "add", "auto", "dev@example")
	if code != 2 || !strings.Contains(got, `"auto" cannot name a host`) || !strings.Contains(got, "Pick another name.") {
		t.Fatalf("host add auto: exit %d\n%s", code, got)
	}
}

func TestNewNamedPlacementGrammar(t *testing.T) {
	newTestHost(t) // saves "box" with a live fake host helper
	t.Setenv(client.DefaultHostEnv(), "")

	// 1. No host with sole non-shared host ("box") starts a session on box.
	out, errOut, code := mainRun(t, "new", "--wall", "none", "--downgrade", "--detach", "--json", "--", "sleep", "60")
	var s client.Session
	if code != 0 || errOut != "" || json.Unmarshal([]byte(out), &s) != nil || s.ID == "" {
		t.Fatalf("new (sole host) = exit %d, out=%q, err=%q", code, out, errOut)
	}

	// 2. "--" first without host also uses the resolved host.
	out, errOut, code = mainRun(t, "new", "--wall", "none", "--downgrade", "--detach", "--json", "--", "echo", "hi")
	if code != 0 || errOut != "" {
		t.Fatalf("new -- echo hi = exit %d, out=%q, err=%q", code, out, errOut)
	}

	// 3. Add a second host: `new` without a host fails with exit code 2.
	if err := client.SaveHost(context.Background(), client.Host{Name: "other", SSH: "dev@other"}); err != nil {
		t.Fatal(err)
	}
	got, code := lineErr(t, "new", "--detach")
	if code != 2 || !strings.Contains(got, "name a host: you have 2 hosts and no default") ||
		!strings.Contains(got, brand.Name+" host default box") {
		t.Fatalf("new (2 hosts, no default) = exit %d\n%s", code, got)
	}

	// 4. `host default box` makes `new` without a host work again.
	if err := client.SaveDefaultHost(context.Background(), "box"); err != nil {
		t.Fatal(err)
	}
	out, errOut, code = mainRun(t, "new", "--wall", "none", "--downgrade", "--detach", "--json", "--", "sleep", "60")
	if code != 0 || errOut != "" {
		t.Fatalf("new (with host default box) = exit %d, out=%q, err=%q", code, out, errOut)
	}

	// 5. DefaultHostEnv() overrides hosts.toml default.
	t.Setenv(client.DefaultHostEnv(), "missing-env-host")
	got, code = lineErr(t, "new", "--detach")
	if code != 3 || !strings.Contains(got, client.DefaultHostEnv()) {
		t.Fatalf("new (bad env default) = exit %d\n%s", code, got)
	}
	t.Setenv(client.DefaultHostEnv(), "")

	// 6. `new -` uses the last attached session's saved host.
	client.RememberLast("box", s.ID, s.Name)
	out, errOut, code = mainRun(t, "new", "-", "--wall", "none", "--downgrade", "--detach", "--json", "--", "sleep", "60")
	if code != 0 || errOut != "" {
		t.Fatalf("new - = exit %d, out=%q, err=%q", code, out, errOut)
	}

	// 7. Two words before "--" fails with exit code 2 (including with "-").
	got, code = lineErr(t, "new", "-", "htop")
	if code != 2 || !strings.Contains(got, "new takes one host. A command goes after --.") ||
		!strings.Contains(got, brand.Name+" new - -- htop") {
		t.Fatalf("new - htop = exit %d\n%s", code, got)
	}

	// 8. `new auto` refuses wall levels weaker than gvisor (question 5).
	got, code = lineErr(t, "new", "auto", "--wall", "process", "--detach")
	if code != 5 || !strings.Contains(got, "gvisor is the weakest level auto accepts") {
		t.Fatalf("new auto --wall process = exit %d\n%s", code, got)
	}
}
