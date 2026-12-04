package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host"
)

func TestNonTTYExecEnvUnwalledAndWalledSecretBoundaries(t *testing.T) {
	resolved := client.NewArgs{
		Env: map[string]string{
			"APP_ENV":            "ci",
			brand.Env("SESSION"): "spoofed",
		},
		Secrets: map[string]api.Secret{
			"BOUND_API":   "bound-secret",
			"EXPOSED_TOK": "exposed-secret",
			"SSH_PRIV":    "ssh-key-bytes",
			"JUDGE_KEY":   "judge-secret",
		},
		ExposedSecrets: []string{"EXPOSED_TOK"},
		SSHKeys:        []string{"SSH_PRIV"},
		Classifier:     &api.ClassifierConfig{Key: "JUDGE_KEY"},
	}

	// Unwalled session gets resolved --env and all non-SSH secrets.
	unwalled := nonTTYExecEnv(&client.Session{
		ID:   "abcd2345",
		Wall: &api.WallInfo{Level: api.LevelNone, Driver: api.LevelNone},
	}, resolved)
	if unwalled["APP_ENV"] != "ci" || unwalled["BOUND_API"] != "bound-secret" || unwalled["EXPOSED_TOK"] != "exposed-secret" {
		t.Fatalf("unwalled env = %#v, missing expected --env or --secret", unwalled)
	}
	if _, leaked := unwalled["SSH_PRIV"]; leaked {
		t.Fatalf("unwalled env leaked SSH key: %#v", unwalled)
	}
	if _, spoofed := unwalled[brand.Env("SESSION")]; spoofed {
		t.Fatalf("unwalled env included protected brand env key: %#v", unwalled)
	}

	// Walled sandbox gets ONLY host-approved ExposedSecrets; bound secrets,
	// SSH keys, classifier keys, and --env (already in guest env) stay out.
	walled := nonTTYExecEnv(&client.Session{
		ID:             "abcd2345",
		Wall:           &api.WallInfo{Level: api.LevelProcess, Driver: "process"},
		BoundSecrets:   []string{"BOUND_API"},
		ExposedSecrets: []string{"EXPOSED_TOK"},
		SSHKeys:        []string{"SSH_PRIV"},
	}, resolved)
	if len(walled) != 1 || walled["EXPOSED_TOK"] != "exposed-secret" {
		t.Fatalf("walled env = %#v, want ONLY EXPOSED_TOK", walled)
	}

	// Walled sandbox with only bound secrets gets nil (zero secrets sent).
	boundOnly := nonTTYExecEnv(&client.Session{
		ID:           "abcd2345",
		Wall:         &api.WallInfo{Level: api.LevelMicroVM, Driver: "cloud-hypervisor"},
		BoundSecrets: []string{"BOUND_API"},
	}, client.NewArgs{
		Secrets: map[string]api.Secret{"BOUND_API": "bound-secret"},
	})
	if len(boundOnly) != 0 {
		t.Fatalf("walled bound-only env = %#v, want empty", boundOnly)
	}
}

func TestNewNonTTYExecDeliversEnvSecretsPreservesArgvAndEmitsStopHook(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	th := newTestHost(t)
	hookLog := filepath.Join(t.TempDir(), "stop-hook.log")
	cfg := `
[secrets.CI_SECRET]
command = "printf 'super-secret-42'"
on_hosts = ["box"]

[[hooks]]
events = ["stop"]
run = "cat >> ` + hookLog + `"
`
	if err := os.WriteFile(client.SettingsPath(), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	userArgv := []string{"/bin/sh", "-c", `printf 'ENV=%s|SEC=%s\n' "$MY_FLAG_ENV" "$CI_SECRET"`}
	args := append([]string{
		"new", "box",
		"--wall", "none", "--downgrade",
		"--name", "ci-env",
		"--env", "MY_FLAG_ENV=from-flag",
		"--secret", "CI_SECRET",
		"--",
	}, userArgv...)
	out, errOut, code := mainRun(t, args...)
	if code != 0 {
		t.Fatalf("non-TTY new failed: code=%d out=%q err=%q", code, out, errOut)
	}
	if strings.TrimSpace(out) != "ENV=from-flag|SEC=super-secret-42" {
		t.Fatalf("stdout = %q, want ENV=from-flag|SEC=super-secret-42", out)
	}

	list := liveList(t, th)
	if len(list) != 1 || list[0].Name != "ci-env" || list[0].State != api.StateStopped {
		t.Fatalf("sessions = %+v, want 1 stopped ci-env session", list)
	}
	m, err := host.LoadManifest(list[0].ID)
	if err != nil {
		t.Fatalf("LoadManifest(%s): %v", list[0].ID, err)
	}
	if !slices.Equal(m.Agent.Argv, userArgv) {
		t.Fatalf("manifest Agent.Argv = %q, want user argv %q (not sleep placeholder)", m.Agent.Argv, userArgv)
	}
	if !slices.Equal(m.Agent.Command, userArgv) {
		t.Fatalf("manifest Agent.Command = %q, want user argv %q", m.Agent.Command, userArgv)
	}

	hookBytes, err := os.ReadFile(hookLog)
	if err != nil {
		t.Fatalf("LaptopHookStop did not fire during stopNonTTYExec (read %s): %v", hookLog, err)
	}
	if !strings.Contains(string(hookBytes), `"event":"stop"`) || !strings.Contains(string(hookBytes), list[0].ID) {
		t.Fatalf("stop hook payload = %q, want stop event for session %s", string(hookBytes), list[0].ID)
	}

	// Deferred start (--seed) must also preserve secrets in ResolvedArgs for ssh-exec.
	seedRepo := filepath.Join(t.TempDir(), "seeded")
	initP116Repo(t, seedRepo)
	seedOut, seedErr, seedCode := mainRun(t,
		"new", "box",
		"--wall", "none", "--downgrade",
		"--seed", seedRepo, "--rm",
		"--env", "MY_FLAG_ENV=seeded-env",
		"--secret", "CI_SECRET",
		"--", "/bin/sh", "-c", `printf 'SEED=%s|%s\n' "$MY_FLAG_ENV" "$CI_SECRET"`,
	)
	if seedCode != 0 || strings.TrimSpace(seedOut) != "SEED=seeded-env|super-secret-42" {
		t.Fatalf("seeded non-TTY new with env+secret: code=%d out=%q err=%q", seedCode, seedOut, seedErr)
	}
}
