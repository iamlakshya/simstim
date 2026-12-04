package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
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
	"github.com/iamlakshya/simstim/internal/provider"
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

func TestFinishThrowawayChecksSessionMachineOwnerAndCleansSideEffects(t *testing.T) {
	var created *fakeE2BMachine
	newFakeE2BProvider(t, func(_ int, _ provider.Request, m *fakeE2BMachine) error {
		created = m
		m.tr.Features = append(m.tr.Features, api.FeatureEvents)
		m.tr.Answers["sandbox.probe"] = gvisorProbe()
		m.tr.Answers["sandbox.prepare"] = api.PrepareResult{Level: api.LevelGVisor, Driver: "gvisor", BootMS: 90, Arch: "amd64"}
		return nil
	})
	if _, _, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--detach"); err != nil {
		t.Fatalf("new --machine e2b: %v", err)
	}
	h, err := client.FindHost("m-work")
	if err != nil {
		t.Fatalf("FindHost(m-work): %v", err)
	}
	childDir := t.TempDir()
	if err := client.RememberFolderSession(client.FolderSession{
		Folder:    childDir,
		Agent:     "claude",
		Host:      "m-work",
		SessionID: "child234",
	}); err != nil {
		t.Fatalf("RememberFolderSession: %v", err)
	}

	var errBuf bytes.Buffer
	cmd := newCmd()
	ios := &IOStreams{In: strings.NewReader(""), Out: io.Discard, ErrOut: &errBuf}
	attachIO(cmd, ios)
	cmd.SetContext(withApp(withIO(context.Background(), ios), defaultApp()))

	// Secondary throwaway session must NOT destroy the per-session machine,
	// and must clean up its folder-session mapping.
	created.tr.Answers["session.finish"] = api.SessionFinishResult{ID: "child234", Name: "child", Action: "removed"}
	if err := finishThrowaway(cmd, h, "child234"); err != nil {
		t.Fatalf("finishThrowaway(non-owner): %v", err)
	}
	created.mu.Lock()
	destroyed := slices.Contains(created.calls, "destroy")
	created.mu.Unlock()
	if destroyed {
		t.Fatalf("finishThrowaway(non-owner) destroyed per-session machine (calls=%v)", created.calls)
	}
	if _, err := client.FindHost("m-work"); err != nil {
		t.Fatalf("finishThrowaway(non-owner) forgot host m-work: %v", err)
	}
	if rec, ok, err := client.LookupFolderSession(childDir, "claude", "m-work"); err != nil || ok {
		t.Fatalf("folder session for removed throwaway still present: rec=%+v ok=%v err=%v", rec, ok, err)
	}

	// Removing the owner session DOES destroy the machine and forget the host.
	created.tr.Answers["session.finish"] = api.SessionFinishResult{ID: "abcd2342", Name: "work", Action: "removed"}
	if err := finishThrowaway(cmd, h, "abcd2342"); err != nil {
		t.Fatalf("finishThrowaway(owner): %v", err)
	}
	created.mu.Lock()
	destroyed = slices.Contains(created.calls, "destroy")
	created.mu.Unlock()
	if !destroyed {
		t.Fatalf("finishThrowaway(owner) did not destroy per-session machine (calls=%v)", created.calls)
	}
	if _, err := client.FindHost("m-work"); err == nil {
		t.Fatal("finishThrowaway(owner) did not forget host m-work")
	}
}

func TestNewNonTTYExecCleanupErrorNormalizesCancelAndHints(t *testing.T) {
	cmd := newCmd()
	cleanErr := errors.New("dial failed")

	// Bare *cancelError must receive a valid cleanup Try: hint.
	errBare := newNonTTYExecCleanupError(cmd, "box", "abcd2345", true, cancelled(), cleanErr)
	repBare := failure(errBare, cmd, false)
	if repBare.code != "cancelled" || repBare.kind != client.KindCancelled {
		t.Fatalf("bare cancel report = %+v, want cancelled/KindCancelled", repBare)
	}
	if !strings.Contains(repBare.try, brand.Name+" rm box/abcd2345") {
		t.Fatalf("bare cancel Try = %q, want rm hint", repBare.try)
	}
	if strings.Contains(repBare.msg, "Nothing changed") {
		t.Fatalf("bare cancel msg still claims Nothing changed: %q", repBare.msg)
	}

	// Raw context.Canceled under signal must not keep code=internal + debugHint.
	errSig := newNonTTYExecCleanupError(cmd, "box", "abcd2345", false, context.Canceled, cleanErr)
	repSig := failure(errSig, cmd, true)
	if repSig.code != "cancelled" || repSig.kind != client.KindCancelled {
		t.Fatalf("signal cancel report = %+v, want cancelled/KindCancelled", repSig)
	}
	if !strings.Contains(repSig.try, brand.Name+" stop box/abcd2345") {
		t.Fatalf("signal cancel Try = %q, want stop hint", repSig.try)
	}
}
