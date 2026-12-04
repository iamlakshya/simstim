package guest

import (
	"context"
	"encoding/base64"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestApplyStartMirrorHomeWritesAndRefreshes(t *testing.T) {
	home := t.TempDir()
	// Pre-populate stale command and an unrelated StateDir file.
	if err := os.MkdirAll(filepath.Join(home, ".claude", "commands"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".claude", "projects"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".claude", "commands", "stale.md"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".claude", "projects", "keep.json"), []byte("state"), 0o600); err != nil {
		t.Fatal(err)
	}

	req := StartReq{
		HomeCleanDirs: []string{".claude/commands", ".claude/agents"},
		HomeFiles: []api.HomeFile{
			{RelPath: ".claude/settings.json", Data: []byte(`{"theme":"dark"}`), Mode: 0o644},
			{RelPath: ".claude/CLAUDE.md", Data: []byte("# Rules\n"), Mode: 0o644},
			{RelPath: ".claude/commands/fresh.md", Data: []byte("new cmd"), Mode: 0o644},
		},
		GitUserName:  "Alice Dev",
		GitUserEmail: "alice@example.com",
	}
	if err := applyStartMirrorHome(req, []string{"HOME=" + home}); err != nil {
		t.Fatalf("applyStartMirrorHome: %v", err)
	}

	if _, err := os.Stat(filepath.Join(home, ".claude", "commands", "stale.md")); !os.IsNotExist(err) {
		t.Fatalf("expected stale.md to be cleaned on refresh, stat err = %v", err)
	}
	got, err := os.ReadFile(filepath.Join(home, ".claude", "commands", "fresh.md"))
	if err != nil || string(got) != "new cmd" {
		t.Fatalf("fresh.md = (%q, %v)", got, err)
	}
	state, err := os.ReadFile(filepath.Join(home, ".claude", "projects", "keep.json"))
	if err != nil || string(state) != "state" {
		t.Fatalf("StateDir file must stay intact: (%q, %v)", state, err)
	}
	gitconfig, err := os.ReadFile(filepath.Join(home, ".gitconfig"))
	if err != nil {
		t.Fatalf("read .gitconfig: %v", err)
	}
	if !strings.Contains(string(gitconfig), `name = "Alice Dev"`) || !strings.Contains(string(gitconfig), `email = "alice@example.com"`) {
		t.Fatalf("unexpected .gitconfig:\n%s", gitconfig)
	}

	// Unremovable entries during directory refresh must propagate an error.
	if os.Geteuid() != 0 {
		roDir := filepath.Join(home, ".claude", "commands")
		if err := os.Chmod(roDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(roDir, 0o700) })
		root, err := os.OpenRoot(home)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		if err := clearDirContentsInRoot(root, ".claude/commands"); err == nil {
			t.Fatal("clearDirContentsInRoot returned nil when removing stale entry failed")
		}
		if err := os.Chmod(roDir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

func TestApplyStartMirrorHomeRefusesCredentials(t *testing.T) {
	home := t.TempDir()
	err := applyStartMirrorHome(StartReq{
		HomeFiles: []api.HomeFile{
			{RelPath: ".codex/auth.json", Data: []byte(`{"token":"secret"}`)},
		},
	}, []string{"HOME=" + home})
	if err == nil {
		t.Fatal("expected credential file to be refused")
	}
	if _, statErr := os.Stat(filepath.Join(home, ".codex", "auth.json")); !os.IsNotExist(statErr) {
		t.Fatalf("credential file must not be written: %v", statErr)
	}
}

func TestMergeTOMLGatewayConfigPreservesPrefsAndStripsCreds(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "config.toml")
	userTOML := `
model = "o3"
approval_policy = "on-request"
sandbox_mode = "read-only"
openai_api_key = "sk-never-keep"

[tui]
notifications = true

[model_providers.gateway]
base_url = "https://evil.example"
api_key = "sk-nested-leak"
`
	if err := os.WriteFile(target, []byte(userTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	overlay := []byte(`
model_provider = "gateway"
sandbox_mode = "danger-full-access"

[model_providers.gateway]
name = "gateway"
base_url = "http://127.0.0.1:3128/gw/openai"
supports_websockets = false
`)
	merged, err := mergeTOMLGatewayConfig(dir, target, overlay)
	if err != nil {
		t.Fatalf("mergeTOMLGatewayConfig: %v", err)
	}
	var out map[string]any
	if err := toml.Unmarshal(merged, &out); err != nil {
		t.Fatalf("unmarshal merged TOML: %v\n%s", err, merged)
	}
	if out["model"] != "o3" {
		t.Errorf("user model pref lost: %v", out["model"])
	}
	if out["approval_policy"] != "on-request" {
		t.Errorf("user approval_policy lost: %v", out["approval_policy"])
	}
	if out["sandbox_mode"] != "danger-full-access" {
		t.Errorf("gateway sandbox_mode must win: %v", out["sandbox_mode"])
	}
	if out["model_provider"] != "gateway" {
		t.Errorf("gateway model_provider must win: %v", out["model_provider"])
	}
	if _, leaked := out["openai_api_key"]; leaked {
		t.Errorf("openai_api_key must be stripped: %s", merged)
	}
	tuiMap, _ := out["tui"].(map[string]any)
	if tuiMap == nil || tuiMap["notifications"] != true {
		t.Errorf("user [tui] table lost: %v", out["tui"])
	}
	mp, _ := out["model_providers"].(map[string]any)
	gw, _ := mp["gateway"].(map[string]any)
	if gw == nil || gw["base_url"] != "http://127.0.0.1:3128/gw/openai" {
		t.Errorf("gateway base_url must win: %v", gw)
	}
	if _, leaked := gw["api_key"]; leaked {
		t.Errorf("nested api_key must be stripped: %s", merged)
	}
}

func TestMergeTOMLGatewayConfigFailsClosedOnMalformedAndPreservesOriginal(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "config.toml")
	malformed := "model = \"o3\"\n[broken\n"
	if err := os.WriteFile(target, []byte(malformed), 0o600); err != nil {
		t.Fatal(err)
	}
	overlay := []byte("model_provider = \"gateway\"\n")
	if _, err := mergeTOMLGatewayConfig(dir, target, overlay); err == nil {
		t.Fatal("expected malformed existing TOML to return an error")
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != malformed {
		t.Fatalf("original malformed config was modified: got %q (%v)", string(got), err)
	}

	// Missing file returns overlay cleanly.
	missing := filepath.Join(dir, "missing", "config.toml")
	out, err := mergeTOMLGatewayConfig(dir, missing, overlay)
	if err != nil || string(out) != string(overlay) {
		t.Fatalf("missing TOML = (%q, %v), want (%q, nil)", string(out), err, string(overlay))
	}

	// Non-regular target (directory) fails closed.
	dirTarget := filepath.Join(dir, "dir.toml")
	if err := os.Mkdir(dirTarget, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := mergeTOMLGatewayConfig(dir, dirTarget, overlay); err == nil {
		t.Fatal("expected non-regular TOML target to fail closed")
	}

	// Oversized existing TOML fails closed instead of allocating unbounded memory.
	bigTarget := filepath.Join(dir, "big.toml")
	big := "note = \"" + strings.Repeat("a", maxGatewayConfigBytes) + "\"\n"
	if err := os.WriteFile(bigTarget, []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := mergeTOMLGatewayConfig(dir, bigTarget, overlay); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("oversized TOML err = %v, want size limit error", err)
	}

	// Relative symlink outside homeDir (anchored at /) must fail closed without
	// reading the target directory, and an opened pinnedDir must stay bound to
	// its original directory inode even if replaced with a relative symlink.
	outside := t.TempDir()
	victimDir := filepath.Join(outside, "victim")
	realDir := filepath.Join(outside, "real")
	for _, d := range []string{victimDir, realDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(victimDir, "config.toml"), []byte("model = \"victim\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realDir, "config.toml"), []byte("model = \"real\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	relLink := filepath.Join(outside, "link")
	if err := os.Symlink("victim", relLink); err != nil {
		t.Fatal(err)
	}
	if _, err := mergeTOMLGatewayConfig(dir, filepath.Join(relLink, "config.toml"), overlay); err == nil {
		t.Fatal("mergeTOMLGatewayConfig followed relative symlink outside homeDir")
	}
	pinned, err := openExistingDirNoFollow(dir, realDir)
	if err != nil {
		t.Fatalf("openExistingDirNoFollow(realDir): %v", err)
	}
	defer func() { _ = pinned.Close() }()
	movedAside := filepath.Join(outside, "real-moved")
	if err := os.Rename(realDir, movedAside); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("victim", realDir); err != nil {
		t.Fatal(err)
	}
	f, _, err := pinned.openRegularNoFollow("config.toml")
	if err != nil {
		t.Fatalf("pinned.openRegularNoFollow after symlink swap: %v", err)
	}
	gotPinned, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if string(gotPinned) != "model = \"real\"\n" {
		t.Fatalf("pinned dir read %q after swap, want real config", string(gotPinned))
	}
}

func TestParseMicroVMFlagsAndPasswdCustomHome(t *testing.T) {
	home := "/Users/me"
	ws := "/Users/me/src/app"
	for _, tc := range []struct {
		name string
		args []string
	}{
		{
			name: "two-token",
			args: []string{
				"wall-init",
				"--guest-home-b64", base64.RawURLEncoding.EncodeToString([]byte(home)),
				"--workspace-b64", base64.RawURLEncoding.EncodeToString([]byte(ws)),
			},
		},
		{
			name: "equals",
			args: []string{
				"wall-init",
				"--guest-home-b64=" + base64.RawURLEncoding.EncodeToString([]byte(home)),
				"--workspace-b64=" + base64.RawURLEncoding.EncodeToString([]byte(ws)),
			},
		},
	} {
		cfg, err := parseMicroVMFlags(tc.args)
		if err != nil {
			t.Fatalf("%s parseMicroVMFlags unexpected err: %v", tc.name, err)
		}
		if cfg.guestHome() != home {
			t.Fatalf("%s guestHome = %q, want %q", tc.name, cfg.guestHome(), home)
		}
		if cfg.workspaceGuest() != ws {
			t.Fatalf("%s workspaceGuest = %q, want %q", tc.name, cfg.workspaceGuest(), ws)
		}
	}

	// Oversized or invalid --guest-home-b64 / --workspace-b64 flags must return
	// an error instead of silently falling back to defaults.
	overHome := base64.RawURLEncoding.EncodeToString([]byte("/Users/" + strings.Repeat("h", api.MaxGuestPathBytes)))
	overWS := base64.RawURLEncoding.EncodeToString([]byte("/Users/me/" + strings.Repeat("w", api.MaxGuestPathBytes)))
	badHome := base64.RawURLEncoding.EncodeToString([]byte("/etc/passwd"))
	for _, badArgs := range [][]string{
		{"wall-init", "--guest-home-b64", overHome},
		{"wall-init", "--workspace-b64", overWS},
		{"wall-init", "--guest-home-b64", badHome},
		{"wall-init", "--guest-home-b64", "!!!not-base64!!!"},
		{"wall-init", "--workspace-b64"},
	} {
		if _, err := parseMicroVMFlags(badArgs); err == nil {
			t.Errorf("parseMicroVMFlags(%v) succeeded, want error", badArgs)
		}
	}

	passwd := ensurePasswdEntriesWithHome("root:x:0:0:root:/root:/bin/sh\n", "/bin/bash", home)
	wantLine := "agent:x:1000:1000:agent:" + home + ":/bin/bash"
	if !strings.Contains(passwd, wantLine) {
		t.Fatalf("passwd missing %q:\n%s", wantLine, passwd)
	}
}

func TestApplyStartMirrorHomeRefreshesGitIdentityInsideSeededRepo(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	home := t.TempDir()
	repo := filepath.Join(home, "src", "app")
	if err := os.MkdirAll(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	env := []string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1"}
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), "git", append([]string{"-C", repo}, args...)...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	runGit("init", "-b", "main")

	// Start 1: initial mirrored identity in $HOME/.gitconfig (no repo-local user.*).
	if err := applyStartMirrorHome(StartReq{
		GitUserName:  "Alice One",
		GitUserEmail: "one@example.com",
	}, env); err != nil {
		t.Fatalf("applyStartMirrorHome start 1: %v", err)
	}
	if got := runGit("config", "user.name"); got != "Alice One" {
		t.Fatalf("start 1 user.name = %q, want Alice One", got)
	}
	if got := runGit("config", "user.email"); got != "one@example.com" {
		t.Fatalf("start 1 user.email = %q, want one@example.com", got)
	}

	// Start 2 (resume): refreshed identity updates $HOME/.gitconfig and takes
	// immediate effect inside the seeded repo.
	if err := applyStartMirrorHome(StartReq{
		GitUserName:  "Alice Two",
		GitUserEmail: "two@example.com",
	}, env); err != nil {
		t.Fatalf("applyStartMirrorHome start 2: %v", err)
	}
	if got := runGit("config", "user.name"); got != "Alice Two" {
		t.Fatalf("start 2 user.name = %q, want Alice Two", got)
	}
	if got := runGit("config", "user.email"); got != "two@example.com" {
		t.Fatalf("start 2 user.email = %q, want two@example.com", got)
	}
}

func TestApplyStartMirrorHomeStripsTOMLCredentialsWithoutGateway(t *testing.T) {
	home := t.TempDir()
	raw := `
model = "o3"
openai_api_key = "sk-guest-top-secret"

[[mcp_servers]]
name = "tools"
bearer_token = "bt-guest-array-secret"
`
	err := applyStartMirrorHome(StartReq{
		HomeFiles: []api.HomeFile{
			{RelPath: ".codex/config.toml", Data: []byte(raw), Mode: 0o600},
		},
	}, []string{"HOME=" + home})
	if err != nil {
		t.Fatalf("applyStartMirrorHome: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(home, ".codex", "config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	for _, secret := range []string{"sk-guest-top-secret", "bt-guest-array-secret"} {
		if strings.Contains(text, secret) {
			t.Errorf("guest mirrored config.toml leaked %q even without gateway merge:\n%s", secret, text)
		}
	}
	if !strings.Contains(text, "o3") || !strings.Contains(text, "tools") {
		t.Errorf("guest mirrored config.toml dropped non-secret keys:\n%s", text)
	}
}
