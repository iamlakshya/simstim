package host

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

func TestResolveHostWalledSetupHooksTrustAndResumeFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix executable bits are not tested on Windows")
	}
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))

	// Plant a host hook under ~/.config/<brand>/hooks/setup to prove walled
	// sessions NEVER fall back to host-side hooks.
	hostHookFile := hostHookPath("setup")
	if err := os.MkdirAll(filepath.Dir(hostHookFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hostHookFile, []byte("#!/bin/sh\necho host-hook\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	repo := filepath.Join(tmp, "app")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	// No repository script -> walled session gets no hook (never hostHookFile).
	got, err := resolveSandboxedSetupHooks(NewArgs{}, repo, "/work/app", false, nil)
	if err != nil {
		t.Fatalf("empty repo err: %v", err)
	}
	if got.any() {
		t.Fatalf("empty repo must not inherit host hook, got %+v", got)
	}

	// Add executable .<brand>/setup.
	setupPath := filepath.Join(repo, "."+brand.Name, "setup")
	if err := os.MkdirAll(filepath.Dir(setupPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(setupPath, []byte("#!/bin/sh\necho setup-v1\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Untrusted -> returns walled SetupQuestion with v2 hash.
	_, err = resolveSandboxedSetupHooks(NewArgs{}, repo, "/work/app", false, nil)
	q := question(t, err)
	if !q.Walled || q.Repo != repo || q.Script != setupPath || q.Hash == "" {
		t.Fatalf("unexpected walled SetupQuestion: %+v", q)
	}

	// --no-setup-script skips without reading scripts.
	got, err = resolveSandboxedSetupHooks(NewArgs{Setup: api.SetupSkip}, repo, "/work/app", false, nil)
	if err != nil || got.any() {
		t.Fatalf("--no-setup-script = (%+v, %v), want empty nil", got, err)
	}

	// Remembered refusal skips without asking.
	got, err = resolveSandboxedSetupHooks(NewArgs{SetupTrust: map[string]bool{repo: false}}, repo, "/work/app", false, nil)
	if err != nil || got.any() {
		t.Fatalf("refused repo = (%+v, %v), want empty nil", got, err)
	}

	// Matching hash approves and sets both SetupHook and ResumeHook (idempotent re-run).
	got, err = resolveSandboxedSetupHooks(NewArgs{SetupHashes: map[string]string{repo: q.Hash}}, repo, "/work/app", false, nil)
	if err != nil {
		t.Fatalf("trusted hash err: %v", err)
	}
	wantGuest := "/work/app/." + brand.Name + "/setup"
	if got.setupGuest != wantGuest || got.resumeGuest != wantGuest || got.rootGuest != "/work/app" ||
		got.hash != q.Hash || got.setupSHA == "" || got.resumeSHA != got.setupSHA {
		t.Fatalf("trusted walled hooks = %+v", got)
	}

	// Verify walledResumeHook allows unchanged script and skips modified script.
	m := &Manifest{
		ID: "wl01test",
		Wall: &WallRecord{
			Level:         "process",
			Driver:        "process",
			WorkspaceHost: repo,
		},
	}
	applyWalledSetupHooks(m, got)
	if rh := resumeHook(m); rh != wantGuest {
		t.Fatalf("resumeHook unchanged = %q, want %q", rh, wantGuest)
	}

	// Modify setup script -> next start asks again AND resumeHook skips it.
	if err := os.WriteFile(setupPath, []byte("#!/bin/sh\necho setup-v2\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveSandboxedSetupHooks(NewArgs{SetupHashes: map[string]string{repo: q.Hash}}, repo, "/work/app", false, nil); err == nil {
		t.Fatal("changed script with old hash should ask again")
	}
	if rh := resumeHook(m); rh != "" {
		t.Fatalf("resumeHook after edit = %q, want empty", rh)
	}
}

func TestResolveProvidedWalledSetupHooksAndSeedRebind(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix executable bits are not tested on Windows")
	}
	repo := t.TempDir()
	setupPath := filepath.Join(repo, "."+brand.Name, "setup")
	if err := os.MkdirAll(filepath.Dir(setupPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(setupPath, []byte("#!/bin/sh\necho seed-setup\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	rs := sandbox.InspectSetupScripts(repo, repo)
	if rs == nil {
		t.Fatal("expected inspected setup scripts")
	}

	// Untrusted -> walled SetupQuestion.
	_, err := resolveProvidedWalledSetupHooks(NewArgs{RepoSetup: rs}, "/work/scratch")
	q := question(t, err)
	if !q.Walled || q.Hash != rs.Hash {
		t.Fatalf("provided question = %+v, want walled hash %s", q, rs.Hash)
	}

	// Lazy error is overridden by --no-setup-script, returned otherwise.
	badRS := &api.RepoSetupScripts{
		Repo:        repo,
		ErrorCode:   api.CodeSetupOutside,
		ErrorScript: "." + brand.Name + "/setup",
	}
	if got, err := resolveProvidedWalledSetupHooks(NewArgs{Setup: api.SetupSkip, RepoSetup: badRS}, "/work"); err != nil || got.any() {
		t.Fatalf("--no-setup-script with badRS = (%+v, %v), want empty nil", got, err)
	}
	if _, err := resolveProvidedWalledSetupHooks(NewArgs{RepoSetup: badRS}, "/work"); err == nil {
		t.Fatal("expected setup_outside error for badRS")
	} else {
		var pe *proto.Error
		if b, _ := json.Marshal(err); !strings.Contains(string(b), api.CodeSetupOutside) && pe == nil {
			if err.Error() == "" {
				t.Fatalf("unexpected error: %v", err)
			}
		}
	}

	// Approved provided hooks rebind cleanly when seeded workspace moves from /work/scratch -> /work/myrepo.
	got, err := resolveProvidedWalledSetupHooks(NewArgs{
		SetupHashes: map[string]string{repo: rs.Hash},
		RepoSetup:   rs,
	}, "/work/scratch")
	if err != nil {
		t.Fatalf("approved provided hooks err: %v", err)
	}
	m := &Manifest{
		ID: "sd01test",
		Wall: &WallRecord{
			Level:          "process",
			Driver:         "process",
			WorkspaceHost:  "/tmp/work/myrepo",
			WorkspaceGuest: "/work/myrepo",
		},
		SeedRepos: []api.SeedRepoRecord{{Name: "myrepo", Dir: "/tmp/work/myrepo"}},
	}
	applyWalledSetupHooks(m, got)
	rebindSeededSetupHooks(m)
	want := "/work/myrepo/." + brand.Name + "/setup"
	if m.SetupHook != want || m.ResumeHook != want || m.RunHook != want || m.Wall.SetupRootGuest != "/work/myrepo" {
		t.Fatalf("rebindSeededSetupHooks got setup=%q resume=%q run=%q root=%q", m.SetupHook, m.ResumeHook, m.RunHook, m.Wall.SetupRootGuest)
	}
}

func TestStartArgvWithStatusIsolatesFD3FromScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh status pipe test runs on Unix only")
	}
	dir := t.TempDir()
	// Script deliberately tries to forge exit code 0 on fd 3, then exits 7.
	script := filepath.Join(dir, "setup")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho 0 >&3 2>/dev/null || true\necho from-setup\nexit 7\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	argv := startArgvWithStatus([]string{"/bin/sh", "-c", "echo from-agent"}, script, []string{brand.Env("HOOK") + "=setup"}, nil, true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.ExtraFiles = []*os.File{w}
	out, err := cmd.CombinedOutput()
	_ = w.Close()
	if err != nil {
		t.Fatalf("wrapper failed: %v\n%s", err, string(out))
	}
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil {
		t.Fatalf("read status pipe: %v", err)
	}
	if strings.TrimSpace(line) != "7" {
		t.Fatalf("status pipe reported %q, want %q (script must not forge fd 3)", strings.TrimSpace(line), "7")
	}
	text := string(out)
	if !strings.Contains(text, "from-setup") || !strings.Contains(text, "exited with 7; the agent starts anyway") || !strings.Contains(text, "from-agent") {
		t.Fatalf("unexpected terminal output:\n%s", text)
	}
}
