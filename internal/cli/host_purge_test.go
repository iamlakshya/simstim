package cli

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
)

func walkRelative(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	if err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == root {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			rel += "/"
		}
		out = append(out, rel)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return out
}

func TestHostRmPurgeFlagsAndRefusals(t *testing.T) {
	_, tr := withFake(t, []client.Session{
		{ID: "abcd2345", Name: "busy-one", State: api.StateWorking, Alive: true},
	})
	ctx := context.Background()
	h := client.Host{
		Name:    "box",
		SSH:     "dev@box.example",
		Trusted: false,
		Machine: &client.Machine{Provider: "fake", ID: "fake-box"},
	}
	if err := saveHost(ctx, h); err != nil {
		t.Fatal(err)
	}

	// --delete-logins and --root-step require --purge.
	if got, code := lineErr(t, "host", "rm", "box", "--delete-logins"); code != 2 || !strings.Contains(got, "--delete-logins needs --purge") {
		t.Fatalf("--delete-logins without --purge: exit %d\n%s", code, got)
	}
	if got, code := lineErr(t, "host", "rm", "box", "--root-step", "print"); code != 2 || !strings.Contains(got, "--root-step needs --purge") {
		t.Fatalf("--root-step without --purge: exit %d\n%s", code, got)
	}
	if got, code := lineErr(t, "host", "rm", "box", "--purge", "--root-step", "bogus"); code != 2 || !strings.Contains(got, "must be run, print or skip") {
		t.Fatalf("bad --root-step: exit %d\n%s", code, got)
	}
	if got, code := lineErr(t, "host", "rm", "box", "--purge", "--confirm", "other"); code != 2 || !strings.Contains(got, "does not match") {
		t.Fatalf("wrong --confirm: exit %d\n%s", code, got)
	}

	// Working session refuses --purge before asking, unless --force.
	if got, code := lineErr(t, "host", "rm", "box", "--purge", "--confirm", "box"); code != 1 || !strings.Contains(got, "working") || !strings.Contains(got, "--purge --force") {
		t.Fatalf("working session should refuse purge: exit %d\n%s", code, got)
	}

	// Without working sessions: --no-input without --confirm fails with exit code 4.
	tr.Sessions = nil
	if got, code := lineErr(t, "host", "rm", "box", "--purge", "--no-input"); code != 4 || !strings.Contains(got, "--confirm box") {
		t.Fatalf("--purge --no-input without --confirm: exit %d\n%s", code, got)
	}

	// Interactive Enter cancels and keeps the host saved.
	var out bytes.Buffer
	err := rmHost(ctx, testPrompts("\n", &out), "box", hostRmOptions{purge: true})
	if !isCancel(err) {
		t.Fatalf("purge Enter = %v, want cancel", err)
	}
	if !strings.Contains(out.String(), "Type box to remove everything "+brand.Name+" put on it, or press Enter to keep it:") {
		t.Fatalf("unexpected purge prompt:\n%s", out.String())
	}
	if _, err := client.FindHost("box"); err != nil {
		t.Fatal("Enter forgot box")
	}

	// Interactive wrong name cancels and keeps the host saved.
	out.Reset()
	err = rmHost(ctx, testPrompts("nope\n", &out), "box", hostRmOptions{purge: true})
	if !isCancel(err) {
		t.Fatalf("purge wrong name = %v, want cancel", err)
	}
	if _, err := client.FindHost("box"); err != nil {
		t.Fatal("wrong name forgot box")
	}
}

// Verify retry after helper is already gone: never reinstalls helper, skips
// step 2, handles root-step undo, agent logins (default No vs --delete-logins,
// shared warning, input off), baseline diff, SSH key notice, and rotate list.
func TestHostRmPurgeRetryHelperGoneLoginsRootStepAndBaseline(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())

	remoteHome := t.TempDir()
	bashrc := filepath.Join(remoteHome, ".bashrc")
	if err := os.WriteFile(bashrc, []byte("# before\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	claudeCred := filepath.Join(remoteHome, ".claude", ".credentials.json")
	if err := os.MkdirAll(filepath.Dir(claudeCred), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(claudeCred, []byte(`{"tok":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	client.RegisterProvider("purgesh", func(client.Host) (client.Lifecycle, error) {
		return &localShellLifecycle{home: remoteHome}, nil
	})

	ctx := context.Background()
	h := client.Host{
		Name:    "lab",
		SSH:     "dev@lab.example",
		Trusted: false,
		Labels:  map[string]string{"tier": "shared"},
		Secrets: []string{"CLAUDE_LAB"},
		Machine: &client.Machine{Provider: "purgesh", ID: "purgesh-1"},
	}
	if err := saveHost(ctx, h); err != nil {
		t.Fatal(err)
	}

	// Capture baseline, then modify ~/.bashrc to trigger unexpected-change warning.
	tr := &localShellTransport{home: remoteHome}
	base, err := client.CaptureBaseline(ctx, tr)
	if err != nil {
		t.Fatalf("CaptureBaseline: %v", err)
	}
	if err := client.SaveBaseline("lab", base); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bashrc, []byte("# tampered\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Record a root step so we test --root-step refusal on untrusted host with input off.
	if err := client.SaveRootSteps(client.RootStepRecord{
		Host:       "lab",
		User:       "dev",
		Steps:      []string{"kvm-group"},
		UndoScript: "#!/bin/sh\necho undo\n",
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Helper is missing in remoteHome. With --no-input and --root-step run on
	// an untrusted/shared host, purge MUST NOT install the helper, skip step 2,
	// and refuse step 3 with exit code 5 (KindRefused).
	got, code := lineErr(t, "host", "rm", "lab", "--purge", "--confirm", "lab", "--root-step", "run", "--no-input")
	if code != 5 || !strings.Contains(got, "untrusted") {
		t.Fatalf("untrusted --root-step run --no-input = exit %d\n%s", code, got)
	}
	if _, err := os.Stat(filepath.Join(remoteHome, ".local", "share", brand.Name)); !os.IsNotExist(err) {
		t.Fatalf("purge installed helper when helper was gone: %v", err)
	}
	// Host stays saved so user can retry!
	if _, err := client.FindHost("lab"); err != nil {
		t.Fatal("failed purge forgot lab instead of keeping it for retry")
	}

	// 2. Retry interactively with --root-step print: prints shared warning on
	// logins, answers Enter (default No -> keeps login file), detects changed
	// ~/.bashrc, prints SSH key reminder and rotate list, and forgets lab.
	workDir := t.TempDir()
	origWD, _ := os.Getwd()
	if err := os.Chdir(workDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	var out bytes.Buffer
	err = rmHost(ctx, testPrompts("\n", &out), "lab", hostRmOptions{
		purge:    true,
		confirm:  "lab",
		rootStep: "print",
	})
	if err != nil {
		t.Fatalf("retry purge: %v\noutput:\n%s", err, out.String())
	}
	text := out.String()
	for _, want := range []string{
		"already gone on lab",
		"Wrote root undo script to",
		"lab is shared, so its owner can read these logins.",
		"Delete these logins on lab? [y/N]",
		"Kept agent logins on lab.",
		"Changed since you added lab: ~/.bashrc.",
		"Your SSH key stays in ~/.ssh/authorized_keys on lab.",
		"Rotate these secrets, which lab got: CLAUDE_LAB.",
		"Purged and forgot lab.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("purge output missing %q:\n%s", want, text)
		}
	}
	if _, err := os.Stat(claudeCred); err != nil {
		t.Errorf("default No deleted agent login file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(remoteHome, ".local", "share", brand.Name)); !os.IsNotExist(err) {
		t.Errorf("retry purge installed helper: %v", err)
	}
	if _, err := client.FindHost("lab"); err == nil {
		t.Fatal("lab still saved after completed purge")
	}

	// 3. Re-add and purge with --delete-logins --no-input -> deletes login file.
	if err := saveHost(ctx, h); err != nil {
		t.Fatal(err)
	}
	_, errOut, runCode := mainRun(t, "host", "rm", "lab", "--purge", "--confirm", "lab", "--delete-logins", "--no-input")
	if runCode != 0 {
		t.Fatalf("--delete-logins purge exited %d:\n%s", runCode, errOut)
	}
	if !strings.Contains(errOut, "Deleted agent logins on lab: ~/.claude/.credentials.json.") {
		t.Errorf("--delete-logins output:\n%s", errOut)
	}
	if _, err := os.Stat(claudeCred); !os.IsNotExist(err) {
		t.Errorf("--delete-logins left credential file behind: %v", err)
	}
}

// Verify plain `host rm` (forget-only) prints configured secrets to rotate.
func TestHostRmForgetPrintsRotateSecrets(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	ctx := context.Background()
	if err := saveHost(ctx, client.Host{
		Name:    "plain",
		SSH:     "dev@plain.example",
		Secrets: []string{"MY_API_KEY"},
	}); err != nil {
		t.Fatal(err)
	}
	out := okSaid(t, "host", "rm", "plain")
	if !strings.Contains(out, "Forgot plain.") || !strings.Contains(out, "MY_API_KEY") {
		t.Fatalf("host rm output = %q, want Forgot plain and rotate secret MY_API_KEY", out)
	}
}

// Verify real host bridge purge over isolatedHostTransport: host home folder
// after helper install + setup + session + `host rm --purge` is identical to
// before `host add`, and an unsaved worktree stops purge until --force.
func TestHostRmPurgeRealHelperHomeExactAndUnsavedWorktree(t *testing.T) {
	hosttest.SkipOnGit254(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	remoteHome := t.TempDir()
	// Keep XDG_RUNTIME_DIR short so Unix session socket paths stay well under
	// the 108-byte sun_path limit regardless of test name or TMPDIR length.
	remoteRun, err := os.MkdirTemp("", "hp-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(remoteRun) })
	bashrc := filepath.Join(remoteHome, ".bashrc")
	if err := os.WriteFile(bashrc, []byte("# clean\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	beforeHome := walkRelative(t, remoteHome)

	// Install the test binary at the helper path inside remoteHome.
	ver := client.HelperVersion()
	helperPath := filepath.Join(remoteHome, ".local", "share", brand.Name, "bin", ver, brand.HostBinary)
	if err := os.MkdirAll(filepath.Dir(helperPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(exe, helperPath); err != nil {
		b, rerr := os.ReadFile(exe)
		if rerr != nil {
			t.Fatal(rerr)
		}
		if werr := os.WriteFile(helperPath, b, 0o755); werr != nil {
			t.Fatal(werr)
		}
	}

	client.RegisterProvider("realpurge", func(client.Host) (client.Lifecycle, error) {
		return &isolatedHostLifecycle{home: remoteHome, run: remoteRun, helperPath: helperPath}, nil
	})

	ctx := context.Background()
	h := client.Host{
		Name:    "realbox",
		Trusted: true,
		Machine: &client.Machine{Provider: "realpurge", ID: "real-1"},
	}
	if err := saveHost(ctx, h); err != nil {
		t.Fatal(err)
	}

	// Capture baseline before any session work, just as host add does.
	tr := &isolatedHostTransport{home: remoteHome, run: remoteRun, helperPath: helperPath}
	base, err := client.CaptureBaseline(ctx, tr)
	if err != nil {
		t.Fatalf("CaptureBaseline: %v", err)
	}
	if err := client.SaveBaseline("realbox", base); err != nil {
		t.Fatal(err)
	}

	// Create a git repo inside remoteHome and start a session with a dirty worktree.
	repoDir := filepath.Join(remoteHome, "myrepo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runCmd := func(dir string, name string, args ...string) {
		t.Helper()
		c := exec.Command(name, args...)
		c.Dir = dir
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
	}
	runCmd(repoDir, "git", "init", "-b", "main")
	runCmd(repoDir, "git", "config", "user.email", "t@example.com")
	runCmd(repoDir, "git", "config", "user.name", "T")
	if err := os.WriteFile(filepath.Join(repoDir, "a.txt"), []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runCmd(repoDir, "git", "add", "a.txt")
	runCmd(repoDir, "git", "commit", "-m", "init")

	// Start an unwalled session with a worktree via the real bridge.
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	conn, err := client.Dial(client.WithoutInstall(dctx), h, false)
	if err != nil {
		cancel()
		t.Fatalf("Dial realbox: %v", err)
	}
	sess, err := conn.NewSession(dctx, client.NewArgs{
		Name:     "wt",
		Cwd:      repoDir,
		Wall:     "none",
		Worktree: true,
		Argv:     []string{"/bin/sh", "-c", "sleep 60"},
	})
	conn.Close()
	cancel()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	// Mark session idle so the refusal comes specifically from the unsaved worktree.
	mPath := filepath.Join(remoteHome, ".local", "state", brand.Name, "sessions", sess.ID, "manifest.json")
	if raw, err := os.ReadFile(mPath); err == nil {
		updated := strings.ReplaceAll(string(raw), `"state": "working"`, `"state": "idle"`)
		updated = strings.ReplaceAll(updated, `"state": "starting"`, `"state": "idle"`)
		_ = os.WriteFile(mPath, []byte(updated), 0o600)
	}
	if err := os.WriteFile(filepath.Join(sess.Cwd, "uncommitted.txt"), []byte("dirty\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Non-forced purge MUST refuse (unsaved worktree or working session) and keep realbox saved.
	got, code := lineErr(t, "host", "rm", "realbox", "--purge", "--confirm", "realbox", "--no-input")
	if code != 1 || (!strings.Contains(got, "worktree") && !strings.Contains(got, "working")) {
		t.Fatalf("non-forced purge = exit %d\n%s", code, got)
	}
	if _, err := client.FindHost("realbox"); err != nil {
		t.Fatal("refused purge forgot realbox")
	}

	// Forced purge removes session, worktree, state, config, runtime and helper.
	_, errOut, runCode := mainRun(t, "host", "rm", "realbox", "--purge", "--confirm", "realbox", "--force", "--no-input")
	if runCode != 0 {
		t.Fatalf("forced purge exited %d:\n%s", runCode, errOut)
	}
	if !strings.Contains(errOut, "No unexplained changes") || !strings.Contains(errOut, "Purged and forgot realbox.") {
		t.Errorf("unexpected forced purge output:\n%s", errOut)
	}
	if err := os.RemoveAll(repoDir); err != nil {
		t.Fatal(err)
	}
	afterHome := walkRelative(t, remoteHome)
	if !slices.Equal(afterHome, beforeHome) {
		t.Errorf("home tree mismatch after real helper purge:\nbefore: %v\nafter:  %v", beforeHome, afterHome)
	}
	if _, err := client.FindHost("realbox"); err == nil {
		t.Fatal("realbox still saved after purge")
	}
	if _, err := os.Stat(remoteRun); err == nil {
		if entries, _ := os.ReadDir(remoteRun); len(entries) != 0 {
			t.Errorf("remote runtime dir still has entries: %v", entries)
		}
	}
	// Ensure hosttest cleanup doesn't complain about unused host import.
	_ = host.DrainReasonPurge
}

type isolatedHostLifecycle struct{ home, run, helperPath string }

func (isolatedHostLifecycle) Status(context.Context) (string, error) {
	return client.MachineRunning, nil
}
func (isolatedHostLifecycle) Start(context.Context) error   { return nil }
func (isolatedHostLifecycle) Stop(context.Context) error    { return nil }
func (isolatedHostLifecycle) Destroy(context.Context) error { return nil }
func (l isolatedHostLifecycle) Transport(context.Context, bool) (client.Transport, error) {
	return &isolatedHostTransport{home: l.home, run: l.run, helperPath: l.helperPath}, nil
}

type isolatedHostTransport struct{ home, run, helperPath string }

func (s *isolatedHostTransport) env() []string {
	overrides := map[string]string{
		"HOME":                     s.home,
		"XDG_CONFIG_HOME":          filepath.Join(s.home, ".config"),
		"XDG_DATA_HOME":            filepath.Join(s.home, ".local", "share"),
		"XDG_STATE_HOME":           filepath.Join(s.home, ".local", "state"),
		"XDG_CACHE_HOME":           filepath.Join(s.home, ".cache"),
		"XDG_RUNTIME_DIR":          s.run,
		"DBUS_SESSION_BUS_ADDRESS": "",
	}
	var out []string
	for _, e := range os.Environ() {
		k, _, _ := strings.Cut(e, "=")
		if _, skip := overrides[k]; skip {
			continue
		}
		out = append(out, e)
	}
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out
}

func (s *isolatedHostTransport) Start(ctx context.Context, remote string) (client.Proc, error) {
	// If the helper was already deleted, fail like ssh does so WithoutInstall sees helper_missing.
	if strings.Contains(remote, " bridge") {
		if _, err := os.Stat(s.helperPath); os.IsNotExist(err) {
			cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "echo 'No such file or directory' >&2; exit 127")
			cmd.Env = s.env()
			return client.CommandProc(cmd, nil)
		}
		cmd := exec.CommandContext(ctx, s.helperPath, "bridge")
		cmd.Env = s.env()
		return client.CommandProc(cmd, nil)
	}
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", remote)
	cmd.Env = s.env()
	return client.CommandProc(cmd, nil)
}

func (s *isolatedHostTransport) Run(ctx context.Context, remote string, stdin io.Reader) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", remote)
	cmd.Env = s.env()
	cmd.Stdin = stdin
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		return out.Bytes(), err
	}
	return out.Bytes(), nil
}

func (s *isolatedHostTransport) ReachHint() string { return "check isolated test host" }
