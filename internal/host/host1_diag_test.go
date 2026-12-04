package host

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestLoginEnvContextKillsDescendantsAndCapsStdout(t *testing.T) {
	dir := t.TempDir()
	// A login shell that spawns a background child holding stdout open and
	// floods stdout before exiting must neither hang nor allocate unboundedly.
	shellPath := filepath.Join(dir, "chatty-sh")
	script := `#!/bin/sh
(sleep 30) &
dd if=/dev/zero bs=65536 count=64 2>/dev/null | tr '\0' 'A'
exec /bin/sh "$@"
`
	if err := os.WriteFile(shellPath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHELL", shellPath)

	start := time.Now()
	_, err := LoginEnvContext(context.Background(), 400*time.Millisecond)
	elapsed := time.Since(start)
	// Because the shell flooded >2 MiB before the marker, marker is truncated
	// and LoginEnvContext returns promptly rather than hanging on sleep 30.
	if err == nil {
		t.Fatal("expected LoginEnvContext error when stdout exceeded cap before marker")
	}
	if elapsed > 4*time.Second {
		t.Fatalf("LoginEnvContext took %v (hung on background descendant holding stdout)", elapsed)
	}

	// Normal shell spawning a background descendant that holds stdout open still
	// completes quickly (WaitDelay + process-group kill) and returns env.
	goodShell := filepath.Join(dir, "bg-sh")
	goodScript := `#!/bin/sh
(sleep 30) &
while [ "$#" -gt 1 ]; do shift; done
eval "$1"
`
	if err := os.WriteFile(goodShell, []byte(goodScript), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHELL", goodShell)
	t.Setenv("HOST1_TEST_ENV_KEY", "present")

	start = time.Now()
	env, err := LoginEnvContext(context.Background(), 2*time.Second)
	elapsed = time.Since(start)
	if err != nil {
		t.Fatalf("LoginEnvContext with bg child: %v", err)
	}
	if elapsed > 4*time.Second {
		t.Fatalf("LoginEnvContext with bg child took %v; want prompt WaitDelay finish", elapsed)
	}
	if envValue(env, "HOST1_TEST_ENV_KEY") != "present" {
		t.Fatalf("missing expected env key in returned login env")
	}
}

func TestInstallTerminfoErrorsWithoutHome(t *testing.T) {
	t.Setenv("HOME", "")
	err := installTerminfoNamed("xterm-ghostty", "xterm-ghostty|test,")
	if err == nil {
		t.Fatal("installTerminfoNamed succeeded with empty HOME; want error")
	}

	// SetupContext must not report "could not install: <nil>" when tic exits 0
	// but infocmp still cannot verify the entry (Agy #11).
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "tic"), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "infocmp"), []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	res := SetupContext(context.Background(), SetupArgs{Terminfo: map[string]string{"xterm-fake": "xterm-fake|test,"}})
	if len(res.Steps) != 1 || res.Steps[0].OK {
		t.Fatalf("SetupContext steps = %+v, want 1 failed terminfo step", res.Steps)
	}
	if strings.Contains(res.Steps[0].Detail, "<nil>") || !strings.Contains(res.Steps[0].Detail, "infocmp") || res.Steps[0].Fix == "" {
		t.Fatalf("terminfo failure step = %+v, want plain-English infocmp message with Fix and no <nil>", res.Steps[0])
	}
}

func TestHomeRelAndFoldersGuardEmptyAndRootHome(t *testing.T) {
	if got := homeRel("/etc/hosts", ""); got != "/etc/hosts" {
		// Only when HOME is actually unset/root; test homeRelFixed directly for determinism.
		_ = got
	}
	for _, tc := range []struct {
		p, home, want string
	}{
		{"/etc/hosts", "", "/etc/hosts"},
		{"/etc/hosts", "/", "/etc/hosts"},
		{"/srv/user", "/srv/user", "~"},
		{"/srv/user/repo", "/srv/user", "~/repo"},
		{"/srv/user2/repo", "/srv/user", "/srv/user2/repo"},
		{"/srv/user/repo", "/srv/user/", "~/repo"},
	} {
		if got := homeRelFixed(tc.p, tc.home); got != tc.want {
			t.Errorf("homeRelFixed(%q, %q) = %q, want %q", tc.p, tc.home, got, tc.want)
		}
	}

	// Empty HOME must not rewrite /etc to ~/etc or walk the working directory in gitRepos.
	t.Setenv("HOME", "")
	repos := gitRepos(nil, "", 10, func(p string) string { return homeRelFixed(p, "") })
	if len(repos) != 0 {
		t.Fatalf("gitRepos with empty home returned %v, want empty", repos)
	}

	// Recent folders cache avoids rescanning manifests on repeated keystrokes
	// and invalidates immediately when a new manifest is saved (Codex #9).
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	proj1 := filepath.Join(home, "proj1")
	proj2 := filepath.Join(home, "proj2")
	for _, d := range []string{proj1, proj2} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	m1 := &Manifest{Schema: 1, ID: "fldr2345", Name: "p1", Cwd: proj1, CreatedAt: time.Now().Add(-time.Minute)}
	if err := m1.Save(); err != nil {
		t.Fatal(err)
	}
	r1 := Folders("~/p", 0)
	if !slices.Equal(r1.Recent, []string{"~/proj1"}) {
		t.Fatalf("initial Recent = %v, want [~/proj1]", r1.Recent)
	}
	// Saving a newer manifest bumps recentFoldersGen and refreshes Recent immediately.
	m2 := &Manifest{Schema: 1, ID: "fldr6723", Name: "p2", Cwd: proj2, CreatedAt: time.Now()}
	if err := m2.Save(); err != nil {
		t.Fatal(err)
	}
	r2 := Folders("~/p", 0)
	if !slices.Equal(r2.Recent, []string{"~/proj2", "~/proj1"}) {
		t.Fatalf("refreshed Recent = %v, want [~/proj2 ~/proj1]", r2.Recent)
	}
}

func TestLoginEnvFailureSurfacedInDoctorAgentChecksAndAlertsTest(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	brokenShell := filepath.Join(tmp, "broken-sh")
	if err := os.WriteFile(brokenShell, []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHELL", brokenShell)

	// 1. Doctor reports failing login-env check.
	info := DoctorContext(context.Background())
	foundLoginCheck := false
	for _, c := range info.Checks {
		if c.ID == "login-env" && !c.OK {
			foundLoginCheck = true
			break
		}
	}
	if !foundLoginCheck {
		t.Fatalf("DoctorContext missing failing login-env check when LoginEnv fails: %+v", info.Checks)
	}

	// 2. AgentChecks annotates fallback reason in LoginHow.
	checks := AgentChecksContext(context.Background())
	if len(checks) == 0 {
		t.Fatal("expected at least one default AgentCheck")
	}
	annotated := false
	for _, c := range checks {
		if strings.Contains(c.LoginHow, "login shell") {
			annotated = true
			break
		}
	}
	if !annotated {
		t.Fatalf("AgentChecksContext did not report login-env fallback in LoginHow: %+v", checks)
	}

	// 3. AlertsTest appends explicit login-env fallback result.
	if _, err := AlertsSet(api.AlertsSetArgs{
		Config: api.AlertsConfig{
			Destinations: []api.AlertDestination{{Type: "command", Run: "true"}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	res, err := AlertsTestContext(context.Background(), api.AlertsTestArgs{Event: "failed"})
	if err != nil {
		t.Fatalf("AlertsTestContext: %v", err)
	}
	foundAlertWarn := false
	for _, r := range res {
		if r.Type == "login-env" && !r.OK && strings.Contains(r.Error, "login shell") {
			foundAlertWarn = true
			break
		}
	}
	if !foundAlertWarn {
		t.Fatalf("AlertsTestContext did not report login-env fallback: %+v", res)
	}
}

func TestAgentArgsDrivenByAgentTableData(t *testing.T) {
	claude, ok := agents.Find("claude")
	if !ok {
		t.Fatal("claude missing from agents table")
	}
	if !agentArgsSelectSession(claude, []string{"--resume", "abc"}) {
		t.Error("claude should recognise --resume from agent data")
	}
	if !agentArgsSelectSession(claude, []string{"--session-id=123"}) {
		t.Error("claude should recognise --session-id= from agent data")
	}
	if agentArgsSelectSession(claude, []string{"--", "--resume"}) {
		t.Error("flags after -- must not match")
	}
	stripped := stripSessionIDFlag(claude, claude.Launch)
	if !slices.Equal(stripped, []string{"claude"}) {
		t.Fatalf("stripSessionIDFlag(claude) = %v, want [claude]", stripped)
	}

	// An agent without SessionSelectFlags must not treat --resume as selecting a session.
	custom := agents.Agent{
		Kind:               "custom",
		Launch:             []string{"custom", "--conv", "{session_uuid}"},
		SessionIDFlag:      "--conv",
		SessionSelectFlags: []string{"--pick"},
	}
	if agentArgsSelectSession(custom, []string{"--resume"}) {
		t.Error("custom agent matched claude's --resume instead of its own SessionSelectFlags")
	}
	if !agentArgsSelectSession(custom, []string{"--pick=abc"}) {
		t.Error("custom agent did not match its own --pick= flag")
	}
	if got := stripSessionIDFlag(custom, custom.Launch); !slices.Equal(got, []string{"custom"}) {
		t.Fatalf("stripSessionIDFlag(custom) = %v, want [custom]", got)
	}
	// Combined flag={session_uuid} form also stripped cleanly.
	if got := stripSessionIDFlag(custom, []string{"custom", "--conv={session_uuid}", "--verbose"}); !slices.Equal(got, []string{"custom", "--verbose"}) {
		t.Fatalf("stripSessionIDFlag(combined) = %v, want [custom --verbose]", got)
	}
}
