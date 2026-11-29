package host

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/proto"
)

func writeRepoSandboxFile(t *testing.T, repoDir, body string) string {
	t.Helper()
	p := filepath.Join(repoDir, "."+brand.Name, "sandbox.toml")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

func TestApplyRepoSandboxFileNarrowingAndIgnoredOpenNote(t *testing.T) {
	repoDir := t.TempDir()

	// Asking for preset = "open" is ignored with a note, both from balanced and from default open.
	writeRepoSandboxFile(t, repoDir, `
[sandbox]
wall = "process"
preset = "open"

[network]
deny = ["*.example.net", "evil.example"]
unknown = "allow"
lan = true
`)
	got, notes, err := applyRepoSandboxFile(NewArgs{
		Cwd:            repoDir,
		Wall:           api.LevelGVisor,
		Preset:         "balanced",
		NetworkUnknown: "ask",
	})
	if err != nil {
		t.Fatalf("applyRepoSandboxFile: %v", err)
	}
	if got.Wall != api.LevelGVisor {
		t.Errorf("wall lowered to %q, want %q", got.Wall, api.LevelGVisor)
	}
	if got.Preset != "balanced" {
		t.Errorf("preset loosened to %q, want balanced", got.Preset)
	}
	if got.NetworkUnknown != "ask" {
		t.Errorf("unknown loosened to %q, want ask", got.NetworkUnknown)
	}
	if !slices.Contains(got.NetworkDeny, "*.example.net") || !slices.Contains(got.NetworkDeny, "evil.example") {
		t.Errorf("network deny = %v, want *.example.net and evil.example", got.NetworkDeny)
	}
	joined := strings.Join(notes, "\n")
	for _, want := range []string{
		`sandbox.wall = "process"`,
		`sandbox.preset = "open"`,
		`network.unknown = "allow"`,
		`network.lan = true`,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing note containing %q in:\n%s", want, joined)
		}
	}

	// Asking for preset = "open" when already open still produces a note.
	_, defaultNotes, err := applyRepoSandboxFile(NewArgs{
		Cwd:  repoDir,
		Wall: api.LevelProcess,
	})
	if err != nil {
		t.Fatalf("applyRepoSandboxFile default open: %v", err)
	}
	if !strings.Contains(strings.Join(defaultNotes, "\n"), `sandbox.preset = "open"`) {
		t.Errorf("expected note for preset = open even from default open, got %v", defaultNotes)
	}
}

func TestApplyRepoSandboxFileTightensImmediately(t *testing.T) {
	repoDir := t.TempDir()
	writeRepoSandboxFile(t, repoDir, `
[sandbox]
wall = "microvm"
preset = "locked"

[network]
deny = ["*.example.net"]
unknown = "deny"
lan = false
`)
	got, notes, err := applyRepoSandboxFile(NewArgs{
		Cwd:            repoDir,
		Wall:           api.LevelProcess,
		Preset:         "open",
		NetworkUnknown: "allow",
	})
	if err != nil {
		t.Fatalf("applyRepoSandboxFile: %v", err)
	}
	if got.Wall != api.LevelMicroVM {
		t.Errorf("wall = %q, want microvm", got.Wall)
	}
	if got.Preset != "locked" {
		t.Errorf("preset = %q, want locked", got.Preset)
	}
	if got.NetworkUnknown != "deny" {
		t.Errorf("unknown = %q, want deny", got.NetworkUnknown)
	}
	if got.NetworkLAN == nil || *got.NetworkLAN {
		t.Errorf("network_lan = %v, want false", got.NetworkLAN)
	}
	if !slices.Equal(got.NetworkDeny, []string{"*.example.net"}) {
		t.Errorf("network_deny = %v", got.NetworkDeny)
	}
	if !strings.Contains(strings.Join(notes, "\n"), "raised wall from process to microvm") {
		t.Errorf("expected wall raise note, got %v", notes)
	}
}

func TestApplyRepoSandboxFileRejectsDisallowedTablesKeysAndRules(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"classifier table", "[classifier]\nmode = \"auto\"\n", "classifier"},
		{"lock table", "[lock]\ndeny = [\"a.example\"]\n", "lock"},
		{"secrets table", "[secrets]\nFOO = \"echo hi\"\n", "secrets"},
		{"profiles table", "[profiles.web]\n[profiles.web.sandbox]\npreset = \"open\"\n", "profiles"},
		{"repos table", "[repos.\"github.com/acme/app\"]\n", "repos"},
		{"sandbox.host", "[sandbox]\nhost = [\"my-vps\"]\n", "sandbox.host"},
		{"sandbox.profile", "[sandbox]\nprofile = \"web\"\n", "sandbox.profile"},
		{"sandbox.mounts", "[sandbox]\nmounts = [\"/etc:/mnt/etc\"]\n", "sandbox.mounts"},
		{"sandbox.secrets", "[sandbox]\nsecrets = [\"OPENAI_API_KEY\"]\n", "sandbox.secrets"},
		{"sandbox.ssh_keys", "[sandbox]\nssh_keys = [\"DEPLOY_KEY\"]\n", "sandbox.ssh_keys"},
		{"case alias table", "[Sandbox]\npreset = \"locked\"\n", "Sandbox"},
		{"case alias key", "[sandbox]\npreset = \"locked\"\nPreset = \"open\"\n", "Preset"},
		{"invalid wall", "[sandbox]\nwall = \"auto\"\n", "invalid sandbox.wall"},
		{"invalid preset", "[sandbox]\npreset = \"wide\"\n", "invalid sandbox.preset"},
		{"invalid unknown", "[network]\nunknown = \"classify\"\n", "invalid network.unknown"},
		{"broad allow wildcard", "[network]\nallow = [\"*.vercel.app\"]\n", "invalid network.allow"},
		{"bad toml", "[sandbox\nwall = \"microvm\"\n", "TOML"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repoDir := t.TempDir()
			writeRepoSandboxFile(t, repoDir, tc.body)
			_, _, err := applyRepoSandboxFile(NewArgs{Cwd: repoDir, Wall: api.LevelProcess})
			var pe *proto.Error
			if !errors.As(err, &pe) || pe.Code != api.CodeSandboxFileInvalid {
				t.Fatalf("err = %#v, want proto.Error{%s}", err, api.CodeSandboxFileInvalid)
			}
			if !strings.Contains(pe.Message, tc.want) {
				t.Errorf("message %q does not mention %q", pe.Message, tc.want)
			}
		})
	}
}

func TestApplyRepoSandboxFileRejectsSymlinkEscapeAndNonRegular(t *testing.T) {
	t.Run("symlink escape", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks require elevated privileges on Windows")
		}
		parent := t.TempDir()
		outside := filepath.Join(parent, "outside.toml")
		if err := os.WriteFile(outside, []byte("[sandbox]\npreset = \"locked\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		repoDir := filepath.Join(parent, "repo")
		dir := filepath.Join(repoDir, "."+brand.Name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(dir, "sandbox.toml")); err != nil {
			t.Fatal(err)
		}
		_, _, err := applyRepoSandboxFile(NewArgs{Cwd: repoDir, Wall: api.LevelProcess})
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != api.CodeSandboxFileInvalid {
			t.Fatalf("symlink escape: got %#v, want %s", err, api.CodeSandboxFileInvalid)
		}
	})

	t.Run("directory instead of file", func(t *testing.T) {
		repoDir := t.TempDir()
		p := filepath.Join(repoDir, "."+brand.Name, "sandbox.toml")
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		_, _, err := applyRepoSandboxFile(NewArgs{Cwd: repoDir, Wall: api.LevelProcess})
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != api.CodeSandboxFileInvalid {
			t.Fatalf("directory: got %#v, want %s", err, api.CodeSandboxFileInvalid)
		}
	})
}

func TestApplyRepoSandboxFileProposalsAndHashBinding(t *testing.T) {
	repoDir := t.TempDir()
	h1 := writeRepoSandboxFile(t, repoDir, `
[sandbox]
preset = "locked"

[network]
allow = ["api.stripe.com", "hooks.stripe.com"]
deny = ["*.example.net"]
`)

	// 1. No answers -> CodeGrantQuestion with file hash and proposals.
	_, _, err := applyRepoSandboxFile(NewArgs{Cwd: repoDir, Wall: api.LevelProcess})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != api.CodeGrantQuestion {
		t.Fatalf("first call err = %#v, want %s", err, api.CodeGrantQuestion)
	}
	var q api.GrantQuestion
	if err := json.Unmarshal(pe.Data, &q); err != nil {
		t.Fatalf("unmarshal GrantQuestion: %v", err)
	}
	if q.Repo != repoDir || q.Hash != h1 || !slices.Equal(q.Allow, []string{"api.stripe.com", "hooks.stripe.com"}) {
		t.Fatalf("question = %+v, want repo=%s hash=%s", q, repoDir, h1)
	}

	// 2. Answers with matching GrantHash apply only approved targets.
	got, _, err := applyRepoSandboxFile(NewArgs{
		Cwd:          repoDir,
		Wall:         api.LevelProcess,
		GrantHash:    h1,
		GrantAnswers: map[string]bool{"api.stripe.com": true, "hooks.stripe.com": false},
	})
	if err != nil {
		t.Fatalf("matching GrantHash: %v", err)
	}
	if !slices.Equal(got.NetworkAllow, []string{"api.stripe.com"}) {
		t.Errorf("network_allow = %v, want [api.stripe.com]", got.NetworkAllow)
	}
	if !slices.Equal(got.NetworkDeny, []string{"*.example.net"}) {
		t.Errorf("network_deny = %v, want [*.example.net]", got.NetworkDeny)
	}
	if got.Preset != "locked" {
		t.Errorf("preset = %q, want locked", got.Preset)
	}

	// 3. Remembered GrantTrust with matching hash applies without asking.
	got2, _, err := applyRepoSandboxFile(NewArgs{
		Cwd:  repoDir,
		Wall: api.LevelProcess,
		GrantTrust: map[string]api.GrantRecord{
			repoDir: {Hash: h1, Answers: map[string]bool{"api.stripe.com": true, "hooks.stripe.com": false}},
		},
	})
	if err != nil {
		t.Fatalf("matching GrantTrust: %v", err)
	}
	if !slices.Equal(got2.NetworkAllow, []string{"api.stripe.com"}) {
		t.Errorf("network_allow from GrantTrust = %v", got2.NetworkAllow)
	}

	// 4. File changes -> old GrantHash applies to nothing and host asks again.
	h2 := writeRepoSandboxFile(t, repoDir, `
[sandbox]
preset = "locked"

[network]
allow = ["api.stripe.com", "api.evil.example"]
`)
	if h2 == h1 {
		t.Fatal("expected different SHA-256 after change")
	}
	got3, _, err := applyRepoSandboxFile(NewArgs{
		Cwd:          repoDir,
		Wall:         api.LevelProcess,
		GrantHash:    h1, // stale hash!
		GrantAnswers: map[string]bool{"api.stripe.com": true, "api.evil.example": true},
		GrantTrust: map[string]api.GrantRecord{
			// Even if GrantTrust held h2, explicit stale GrantHash must ask again.
			repoDir: {Hash: h2, Answers: map[string]bool{"api.stripe.com": true, "api.evil.example": true}},
		},
	})
	pe = nil
	if !errors.As(err, &pe) || pe.Code != api.CodeGrantQuestion {
		t.Fatalf("stale GrantHash err = %#v, want %s", err, api.CodeGrantQuestion)
	}
	if len(got3.NetworkAllow) != 0 {
		t.Errorf("stale GrantHash leaked allow entries: %v", got3.NetworkAllow)
	}
	var q2 api.GrantQuestion
	if err := json.Unmarshal(pe.Data, &q2); err != nil {
		t.Fatal(err)
	}
	if q2.Hash != h2 {
		t.Errorf("q2.Hash = %q, want %q", q2.Hash, h2)
	}

	// 5. Partial answers with current hash ask again and apply nothing.
	_, _, err = applyRepoSandboxFile(NewArgs{
		Cwd:          repoDir,
		Wall:         api.LevelProcess,
		GrantHash:    h2,
		GrantAnswers: map[string]bool{"api.stripe.com": true},
	})
	pe = nil
	if !errors.As(err, &pe) || pe.Code != api.CodeGrantQuestion {
		t.Fatalf("partial answers err = %#v, want %s", err, api.CodeGrantQuestion)
	}
}

func TestApplyRepoSandboxFileResolvesGitSubdirAndFeedsEgressEngine(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repoDir := t.TempDir()
	cmd := exec.Command("git", "init", "-q", repoDir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	subDir := filepath.Join(repoDir, "services", "billing")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	h := writeRepoSandboxFile(t, repoDir, `
[sandbox]
preset = "locked"

[network]
allow = ["api.stripe.com", "denied.example.com"]
deny = ["*.example.net"]
unknown = "deny"
lan = false
`)
	// Verify subdirectory resolves to repo root and produces valid egress PolicyTOML.
	resolved, _, err := applyRepoSandboxFile(NewArgs{
		Cwd:          subDir,
		Wall:         api.LevelProcess,
		Preset:       "open",
		GrantHash:    h,
		GrantAnswers: map[string]bool{"api.stripe.com": true, "denied.example.com": false},
	})
	if err != nil {
		t.Fatalf("applyRepoSandboxFile from subdir: %v", err)
	}
	ws, err := checkWalledSettings(resolved)
	if err != nil {
		t.Fatalf("checkWalledSettings: %v", err)
	}
	policyTOML := buildSessionPolicyTOML(ws.preset, ws)
	cfg, err := egress.ParsePolicy([]byte(policyTOML))
	if err != nil {
		t.Fatalf("ParsePolicy: %v\n%s", err, policyTOML)
	}
	eng, err := egress.NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if d := eng.Decide(egress.Request{Host: "api.stripe.com", Port: 443}); d.Action != egress.ActionAllow {
		t.Errorf("approved api.stripe.com: got %+v, want allow", d)
	}
	if d := eng.Decide(egress.Request{Host: "denied.example.com", Port: 443}); d.Action != egress.ActionDeny {
		t.Errorf("refused proposal denied.example.com: got %+v, want deny", d)
	}
	if d := eng.Decide(egress.Request{Host: "a.example.net", Port: 443}); d.Action != egress.ActionDeny {
		t.Errorf("immediate deny a.example.net: got %+v, want deny", d)
	}
	if d := eng.Decide(egress.Request{Host: "example.org", Port: 443}); d.Action != egress.ActionDeny {
		t.Errorf("locked preset example.org: got %+v, want deny", d)
	}
}

func TestHostNewAppliesRepoSandboxFileIntoDeferredManifestAndNotes(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(home, "run"))

	origProbe := probeProcessWall
	origRootfs := ensureWallRootfs
	t.Cleanup(func() {
		probeProcessWall = origProbe
		ensureWallRootfs = origRootfs
	})
	probeProcessWall = func(context.Context) (bool, string, string, string) {
		return true, "0.9.0", "", ""
	}
	fakeRootfs := filepath.Join(home, "rootfs")
	if err := os.MkdirAll(filepath.Join(fakeRootfs, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakeRootfs, "bin", "sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	ensureWallRootfs = func(context.Context, string) (api.ImageRecord, string, error) {
		return api.ImageRecord{Ref: "test:latest", Digest: "sha256:test"}, fakeRootfs, nil
	}

	repoDir := filepath.Join(home, "src", "app")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	h := writeRepoSandboxFile(t, repoDir, `
[sandbox]
preset = "open"

[network]
allow = ["api.stripe.com"]
deny = ["*.example.net"]
`)

	// First call returns CodeGrantQuestion before creating any session.
	_, err := New(NewArgs{
		Cwd:        repoDir,
		Wall:       api.LevelProcess,
		Preset:     "balanced",
		DeferStart: true,
		Argv:       []string{"/bin/sh"},
	})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != api.CodeGrantQuestion {
		t.Fatalf("first New err = %#v, want %s", err, api.CodeGrantQuestion)
	}

	// Second call with matching GrantHash starts deferred session, preserves
	// balanced preset, records note for ignored "open", and embeds allow+deny.
	info, err := New(NewArgs{
		Cwd:          repoDir,
		Wall:         api.LevelProcess,
		Preset:       "balanced",
		DeferStart:   true,
		Argv:         []string{"/bin/sh"},
		GrantHash:    h,
		GrantAnswers: map[string]bool{"api.stripe.com": true},
	})
	if err != nil {
		t.Fatalf("second New: %v", err)
	}
	if info.Wall == nil || info.Wall.Preset != "balanced" {
		t.Fatalf("info.Wall = %+v, want preset balanced", info.Wall)
	}
	if !strings.Contains(strings.Join(info.Notes, "\n"), `sandbox.preset = "open"`) {
		t.Errorf("info.Notes = %v, want note about ignored open preset", info.Notes)
	}
	m, err := LoadManifest(info.ID)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	if !strings.Contains(m.Wall.PolicyTOML, "api.stripe.com") || !strings.Contains(m.Wall.PolicyTOML, "*.example.net") {
		t.Errorf("manifest PolicyTOML missing expected rules:\n%s", m.Wall.PolicyTOML)
	}
}
