package client

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestBuildHookEventValidatesAlertEventSchema(t *testing.T) {
	exitCode := 2
	ev := BuildHookEvent(HookInput{
		Event: LaptopHookFailed,
		Host:  "workbox",
		Session: schema.AlertEventSession{
			ID:    "s1",
			Name:  "auth-fix; $(touch /tmp/pwn)",
			Agent: "claude",
			Dir:   "/srv/repo",
		},
		Time:     time.Date(2026, 4, 12, 10, 23, 45, 123456789, time.FixedZone("EDT", -4*3600)),
		ExitCode: &exitCode,
		Reason:   "exited with error",
	})
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal hook event: %v", err)
	}
	if err := schema.Validate("alert_event", raw); err != nil {
		t.Fatalf("hook event failed alert_event schema validation: %v\njson: %s", err, raw)
	}
	if ev.V != schema.Version {
		t.Fatalf("V = %d, want %d", ev.V, schema.Version)
	}
	if ev.Time.Location() != time.UTC || ev.Time.Nanosecond() != 0 {
		t.Fatalf("Time = %v, want UTC truncated to seconds", ev.Time)
	}
	if !strings.Contains(ev.Summary, "failed (exit 2)") {
		t.Fatalf("Summary = %q, want failure exit summary", ev.Summary)
	}
}

func TestHookEventEnvStripsNULAndIncludesContractVars(t *testing.T) {
	exitCode := 0
	ev := BuildHookEvent(HookInput{
		Event: LaptopHookExited,
		Host:  "box\x00one",
		Session: schema.AlertEventSession{
			ID:    "s2",
			Name:  "fix\x00name",
			Agent: "codex",
			Dir:   "/work/app",
		},
		Time:     time.Date(2026, 4, 12, 10, 0, 0, 0, time.UTC),
		ExitCode: &exitCode,
	})
	got := map[string]string{}
	for _, kv := range HookEventEnv(ev, "/usr/local/bin/tool") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			t.Fatalf("malformed env entry %q", kv)
		}
		if strings.ContainsRune(v, 0) {
			t.Fatalf("env %s still contains NUL byte: %q", k, v)
		}
		got[k] = v
	}
	want := map[string]string{
		brand.Env("EVENT"):         LaptopHookExited,
		brand.Env("EVENT_VERSION"): "1",
		brand.Env("HOST"):          "boxone",
		brand.Env("SESSION_ID"):    "s2",
		brand.Env("SESSION_NAME"):  "fixname",
		brand.Env("SESSION_AGENT"): "codex",
		brand.Env("SESSION_DIR"):   "/work/app",
		brand.Env("EXIT_CODE"):     "0",
		brand.Env("BIN"):           "/usr/local/bin/tool",
		brand.Env("API_LEVEL"):     "1",
		brand.Env("IN_HOOK"):       "1",
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("env %s = %q, want %q", k, got[k], w)
		}
	}
}

func TestCheckHookTimeout(t *testing.T) {
	if d, err := CheckHookTimeout(""); err != nil || d != DefaultLaptopHookTimeout {
		t.Fatalf("empty timeout = (%v, %v), want (%v, nil)", d, err, DefaultLaptopHookTimeout)
	}
	if d, err := CheckHookTimeout("25s"); err != nil || d != 25*time.Second {
		t.Fatalf("25s timeout = (%v, %v), want (25s, nil)", d, err)
	}
	for _, bad := range []string{"0s", "-5s", "61s", "notaduration"} {
		if _, err := CheckHookTimeout(bad); err == nil {
			t.Errorf("CheckHookTimeout(%q) succeeded, want error", bad)
		}
	}
}

func TestRunLaptopHooksStdinEnvFilteringAndRecursionGuard(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell hook test")
	}
	tmp := t.TempDir()
	outJSON := filepath.Join(tmp, "event.json")
	outEnv := filepath.Join(tmp, "event.env")
	sentinel := filepath.Join(tmp, "should-not-exist")

	hooks := []HookConfig{
		{
			Events: []string{LaptopHookPull},
			Run:    "touch " + sentinel,
		},
		{
			Events: []string{LaptopHookDetach},
			Run: "cat > " + outJSON + "; " +
				"printf '%s|%s|%s|%s|%s\n' " +
				"\"$" + brand.Env("EVENT") + "\" " +
				"\"$" + brand.Env("SESSION_NAME") + "\" " +
				"\"$" + brand.Env("BIN") + "\" " +
				"\"$" + brand.Env("API_LEVEL") + "\" " +
				"\"$" + brand.Env("IN_HOOK") + "\" > " + outEnv,
		},
	}
	ev := BuildHookEvent(HookInput{
		Event: LaptopHookDetach,
		Host:  "dev",
		Session: schema.AlertEventSession{
			ID:    "abc123",
			Name:  "demo; touch " + sentinel,
			Agent: "claude",
			Dir:   "/repo",
		},
	})

	// Recursion guard must skip all hooks when InHook is true.
	if fails := RunLaptopHooks(context.Background(), hooks, ev, HookRunOptions{
		Env:     os.Environ(),
		BinPath: "/opt/bin/client",
		InHook:  true,
	}); len(fails) != 0 {
		t.Fatalf("InHook run returned failures: %+v", fails)
	}
	if _, err := os.Stat(outJSON); !os.IsNotExist(err) {
		t.Fatalf("hook ran despite InHook=true")
	}

	// Normal execution runs matching hook only and never interpolates session name.
	fails := RunLaptopHooks(context.Background(), hooks, ev, HookRunOptions{
		Env:     os.Environ(),
		BinPath: "/opt/bin/client",
	})
	if len(fails) != 0 {
		t.Fatalf("unexpected hook failures: %+v", fails)
	}
	if _, err := os.Stat(sentinel); !os.IsNotExist(err) {
		t.Fatalf("non-matching hook ran or session name was shell-evaluated")
	}

	raw, err := os.ReadFile(outJSON)
	if err != nil {
		t.Fatalf("read stdin json: %v", err)
	}
	if err := schema.Validate("alert_event", raw); err != nil {
		t.Fatalf("hook stdin JSON failed schema validation: %v\n%s", err, raw)
	}
	envLine, err := os.ReadFile(outEnv)
	if err != nil {
		t.Fatalf("read env line: %v", err)
	}
	wantEnv := "detach|demo; touch " + sentinel + "|/opt/bin/client|1|1\n"
	if string(envLine) != wantEnv {
		t.Fatalf("env = %q, want %q", string(envLine), wantEnv)
	}
}

func TestRunLaptopHooksTimeoutAndCappedOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell hook test")
	}
	hooks := []HookConfig{
		{
			Run:     "sleep 5",
			Timeout: "150ms",
		},
		{
			Run: "dd if=/dev/zero bs=2048 count=1 2>/dev/null | tr '\\0' 'x'; exit 3",
		},
	}
	ev := BuildHookEvent(HookInput{
		Event:   LaptopHookStop,
		Host:    "dev",
		Session: schema.AlertEventSession{ID: "s1", Name: "w1", Agent: "shell"},
	})
	start := time.Now()
	fails := RunLaptopHooks(context.Background(), hooks, ev, HookRunOptions{
		Env: os.Environ(),
	})
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("timed-out hook took %v, want prompt process-group kill", elapsed)
	}
	if len(fails) != 2 {
		t.Fatalf("got %d failures, want 2: %+v", len(fails), fails)
	}
	if !strings.Contains(fails[0].Message(), "timed out") {
		t.Fatalf("first failure = %q, want timeout message", fails[0].Message())
	}
	if !strings.HasSuffix(fails[1].Output, "…") || len(fails[1].Output) > maxLaptopHookOutput+len("…") {
		t.Fatalf("second failure output not capped: len=%d suffix=%q", len(fails[1].Output), fails[1].Output[max(0, len(fails[1].Output)-10):])
	}
}

func TestInspectTOMLHookPositions(t *testing.T) {
	src := `
[[hooks]]
events = ["detach"]
run = "echo one"

[[hooks]]
events = ["bad"]
run = ""
timeout = "99s"
`
	var s Settings
	ins, err := InspectTOML("config.toml", []byte(src), reflect.TypeOf(&s))
	if err != nil {
		t.Fatalf("InspectTOML: %v", err)
	}
	if got := ins.HookPos(0, "run"); got.Line != 4 {
		t.Errorf("hook 0 run line = %d, want 4", got.Line)
	}
	if got := ins.HookPos(1, "events"); got.Line != 7 {
		t.Errorf("hook 1 events line = %d, want 7", got.Line)
	}
	if got := ins.HookPos(1, "run"); got.Line != 8 {
		t.Errorf("hook 1 run line = %d, want 8", got.Line)
	}
	if got := ins.HookPos(1, "timeout"); got.Line != 9 {
		t.Errorf("hook 1 timeout line = %d, want 9", got.Line)
	}
}

func TestHookTargetUTF8Safe(t *testing.T) {
	in := strings.Repeat("é", 70)
	got := HookTarget(in)
	if !utf8.ValidString(got) {
		t.Fatalf("HookTarget split multi-byte UTF-8 rune: %q", got)
	}
	if n := utf8.RuneCountInString(got); n != 58 || !strings.HasSuffix(got, "…") {
		t.Fatalf("HookTarget rune count = %d (%q), want 58 ending with ellipsis", n, got)
	}
}
