package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestLaptopHooksLifecycleAndJSONSafety(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell hook test")
	}
	th := newTestHost(t)
	logFile := filepath.Join(t.TempDir(), "hooks.jsonl")

	cfgDir := filepath.Dir(filepath.Join(os.Getenv("XDG_CONFIG_HOME"), brand.Name, "config.toml"))
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir config dir: %v", err)
	}
	cfg := `
[[hooks]]
events = ["start", "stop", "rm"]
run = "cat >> ` + logFile + `; echo NOISY_HOOK_STDOUT"

[[hooks]]
events = ["stop"]
run = "echo broken hook output; exit 7"
`
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(cfg), 0o600); err != nil {
		t.Fatalf("write config.toml: %v", err)
	}

	// config check --json must accept the hooks table cleanly.
	chkOut, _, err := runApart(t, "config", "check", "--json")
	if err != nil {
		t.Fatalf("config check --json failed: %v\n%s", err, chkOut)
	}
	var chk schema.ConfigCheckResult
	if err := json.Unmarshal([]byte(chkOut), &chk); err != nil || !chk.OK {
		t.Fatalf("config check result unexpected: err=%v out=%s", err, chkOut)
	}

	// 1. new --detach --json fires "start" and keeps stdout pure JSON.
	newOut, newErr, err := runApart(t, "new", "box", "--agent", "shell", "--name", "hook-demo", "--downgrade", "--detach", "--json")
	if err != nil {
		t.Fatalf("new --detach --json failed: %v\nstderr: %s", err, newErr)
	}
	var started schema.SessionItem
	if err := json.Unmarshal([]byte(newOut), &started); err != nil {
		t.Fatalf("new --json stdout polluted by hook: %v\nstdout: %s", err, newOut)
	}
	if strings.Contains(newOut, "NOISY_HOOK_STDOUT") {
		t.Fatalf("hook stdout leaked into CLI stdout: %s", newOut)
	}

	// 2. stop --json fires "stop"; second hook fails -> JSON warning on stderr, pure JSON on stdout, exit 0.
	stopOut, stopErr, err := runApart(t, "stop", "box/"+started.ID, "--json")
	if err != nil {
		t.Fatalf("stop --json failed despite non-fatal hook error: %v\nstderr: %s", err, stopErr)
	}
	var stopped schema.SessionItem
	if err := json.Unmarshal([]byte(stopOut), &stopped); err != nil {
		t.Fatalf("stop --json stdout invalid: %v\nstdout: %s", err, stopOut)
	}
	var warn schema.WarningLine
	if err := json.Unmarshal([]byte(strings.TrimSpace(stopErr)), &warn); err != nil {
		t.Fatalf("stop --json stderr not valid WarningLine: %v\nstderr: %s", err, stopErr)
	}
	if warn.Warning.Code != "hook_failed" || !strings.Contains(warn.Warning.Message, "broken hook output") {
		t.Fatalf("unexpected hook warning: %+v", warn)
	}

	// 3. rm -y --json fires "rm".
	rmOut, rmErr, err := runApart(t, "rm", "box/"+started.ID, "-y", "--json")
	if err != nil {
		t.Fatalf("rm -y --json failed: %v\nstderr: %s", err, rmErr)
	}
	var removed schema.RemoveResult
	if err := json.Unmarshal([]byte(rmOut), &removed); err != nil {
		t.Fatalf("rm --json stdout invalid: %v\nstdout: %s", err, rmOut)
	}

	// Verify all three recorded JSON lines validate against alert_event schema.
	f, err := os.Open(logFile)
	if err != nil {
		t.Fatalf("open hook log: %v", err)
	}
	defer f.Close()
	var gotEvents []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Bytes()
		if err := schema.Validate("alert_event", line); err != nil {
			t.Fatalf("hook line failed alert_event schema: %v\nline: %s", err, line)
		}
		var ev schema.AlertEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			t.Fatalf("unmarshal hook event: %v", err)
		}
		if ev.Host != th.ch.Name || ev.Session.ID != started.ID {
			t.Errorf("unexpected host/session in %s event: %+v", ev.Event, ev)
		}
		gotEvents = append(gotEvents, ev.Event)
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan hook log: %v", err)
	}
	want := "start,stop,rm"
	if strings.Join(gotEvents, ",") != want {
		t.Fatalf("recorded hook events = %v, want [%s]", gotEvents, want)
	}

	// 4. Recursion guard: with <BRAND>_IN_HOOK=1, no further hook runs.
	t.Setenv(brand.Env("IN_HOOK"), "1")
	out2, _, err := runApart(t, "new", "box", "--agent", "shell", "--name", "hook-guard", "--downgrade", "--detach", "--json")
	if err != nil {
		t.Fatalf("second new failed: %v", err)
	}
	var s2 schema.SessionItem
	if err := json.Unmarshal([]byte(out2), &s2); err != nil {
		t.Fatalf("unmarshal second session: %v", err)
	}
	_, _, _ = runApart(t, "rm", "box/"+s2.ID, "-y", "--json")

	rawAfter, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read hook log after IN_HOOK: %v", err)
	}
	linesAfter := strings.Split(strings.TrimSpace(string(rawAfter)), "\n")
	if len(linesAfter) != 3 {
		t.Fatalf("expected 3 hook events (recursion guard active), got %d:\n%s", len(linesAfter), rawAfter)
	}
}

func TestAttachSessionMetaUsesContextStore(t *testing.T) {
	isoRoot := t.TempDir()
	isoStore := client.NewStore(client.Roots{
		ConfigDir:  filepath.Join(isoRoot, "config"),
		CacheDir:   filepath.Join(isoRoot, "cache"),
		StateDir:   filepath.Join(isoRoot, "state"),
		HomeDir:    filepath.Join(isoRoot, "home"),
		RuntimeDir: filepath.Join(isoRoot, "run"),
	})
	isoStore.RememberLists(map[string]client.HostList{
		"box": {
			At: time.Now(),
			Sessions: []client.Session{{
				ID: "s1", Name: "iso-sess", Agent: "claude", Cwd: "/iso/work",
			}},
		},
	})
	ctx := client.WithStore(context.Background(), isoStore)
	got := attachSessionMeta(ctx, "box", "s1", "")
	if got.Name != "iso-sess" || got.Agent != "claude" || got.Dir != "/iso/work" {
		t.Fatalf("attachSessionMeta = %+v, want metadata from context Store", got)
	}
}
