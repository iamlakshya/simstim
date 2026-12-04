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
	"github.com/iamlakshya/simstim/internal/testhome"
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

func TestApplyRepoSandboxFileIgnoredLooseningNotePerKey(t *testing.T) {
	rel := repoSandboxRel()
	lanFalse := false
	const suffix = "; a repository file can only narrow policy, so it was ignored"

	cases := []struct {
		name      string
		body      string
		args      NewArgs
		wantNotes []string
		check     func(t *testing.T, got NewArgs)
	}{
		{
			name:      "wall lower than current",
			body:      "[sandbox]\nwall = \"process\"\n",
			args:      NewArgs{Wall: api.LevelGVisor},
			wantNotes: []string{rel + ` asked for sandbox.wall = "process" (current gvisor)` + suffix},
			check: func(t *testing.T, got NewArgs) {
				if got.Wall != api.LevelGVisor {
					t.Errorf("wall = %q, want %q", got.Wall, api.LevelGVisor)
				}
			},
		},
		{
			name:      "wall none on walled session",
			body:      "[sandbox]\nwall = \"none\"\n",
			args:      NewArgs{Wall: api.LevelProcess},
			wantNotes: []string{rel + ` asked for sandbox.wall = "none" (current process)` + suffix},
			check: func(t *testing.T, got NewArgs) {
				if got.Wall != api.LevelProcess {
					t.Errorf("wall = %q, want %q", got.Wall, api.LevelProcess)
				}
			},
		},
		{
			name:      "wall none on unwalled session",
			body:      "[sandbox]\nwall = \"none\"\n",
			args:      NewArgs{Wall: api.LevelNone},
			wantNotes: []string{rel + ` asked for sandbox.wall = "none"` + suffix},
			check: func(t *testing.T, got NewArgs) {
				if got.Wall != api.LevelNone {
					t.Errorf("wall = %q, want %q", got.Wall, api.LevelNone)
				}
			},
		},
		{
			name:      "preset open on balanced",
			body:      "[sandbox]\npreset = \"open\"\n",
			args:      NewArgs{Wall: api.LevelProcess, Preset: "balanced"},
			wantNotes: []string{rel + ` asked for sandbox.preset = "open" (current balanced)` + suffix},
			check: func(t *testing.T, got NewArgs) {
				if got.Preset != "balanced" {
					t.Errorf("preset = %q, want balanced", got.Preset)
				}
			},
		},
		{
			name:      "preset open on default open",
			body:      "[sandbox]\npreset = \"open\"\n",
			args:      NewArgs{Wall: api.LevelProcess},
			wantNotes: []string{rel + ` asked for sandbox.preset = "open"` + suffix},
			check: func(t *testing.T, got NewArgs) {
				if got.Preset != "" {
					t.Errorf("preset = %q, want empty", got.Preset)
				}
			},
		},
		{
			name:      "preset balanced on locked",
			body:      "[sandbox]\npreset = \"balanced\"\n",
			args:      NewArgs{Wall: api.LevelProcess, Preset: "locked"},
			wantNotes: []string{rel + ` asked for sandbox.preset = "balanced" (current locked)` + suffix},
			check: func(t *testing.T, got NewArgs) {
				if got.Preset != "locked" {
					t.Errorf("preset = %q, want locked", got.Preset)
				}
			},
		},
		{
			name:      "unknown allow on default deny",
			body:      "[network]\nunknown = \"allow\"\n",
			args:      NewArgs{Wall: api.LevelProcess, Preset: "balanced"},
			wantNotes: []string{rel + ` asked for network.unknown = "allow" (current deny)` + suffix},
			check: func(t *testing.T, got NewArgs) {
				if got.NetworkUnknown != "" {
					t.Errorf("unknown = %q, want empty (default deny)", got.NetworkUnknown)
				}
			},
		},
		{
			name:      "unknown allow on allow",
			body:      "[network]\nunknown = \"allow\"\n",
			args:      NewArgs{Wall: api.LevelProcess, NetworkUnknown: "allow"},
			wantNotes: []string{rel + ` asked for network.unknown = "allow"` + suffix},
			check: func(t *testing.T, got NewArgs) {
				if got.NetworkUnknown != "allow" {
					t.Errorf("unknown = %q, want allow", got.NetworkUnknown)
				}
			},
		},
		{
			name:      "unknown ask on deny",
			body:      "[network]\nunknown = \"ask\"\n",
			args:      NewArgs{Wall: api.LevelProcess, NetworkUnknown: "deny"},
			wantNotes: []string{rel + ` asked for network.unknown = "ask" (current deny)` + suffix},
			check: func(t *testing.T, got NewArgs) {
				if got.NetworkUnknown != "deny" {
					t.Errorf("unknown = %q, want deny", got.NetworkUnknown)
				}
			},
		},
		{
			name:      "lan true on default lan",
			body:      "[network]\nlan = true\n",
			args:      NewArgs{Wall: api.LevelProcess, Preset: "balanced"},
			wantNotes: []string{rel + ` asked for network.lan = true` + suffix},
			check: func(t *testing.T, got NewArgs) {
				if got.NetworkLAN != nil {
					t.Errorf("network_lan = %v, want nil", *got.NetworkLAN)
				}
			},
		},
		{
			name:      "lan true on lan false",
			body:      "[network]\nlan = true\n",
			args:      NewArgs{Wall: api.LevelProcess, NetworkLAN: &lanFalse},
			wantNotes: []string{rel + ` asked for network.lan = true (current false)` + suffix},
			check: func(t *testing.T, got NewArgs) {
				if got.NetworkLAN == nil || *got.NetworkLAN {
					t.Errorf("network_lan = %v, want false", got.NetworkLAN)
				}
			},
		},
		{
			name: "unknown allow and lan true under balanced both noted",
			body: "[network]\nlan = true\nunknown = \"allow\"\n",
			args: NewArgs{Wall: api.LevelProcess, Preset: "balanced"},
			wantNotes: []string{
				rel + ` asked for network.unknown = "allow" (current deny)` + suffix,
				rel + ` asked for network.lan = true` + suffix,
			},
			check: func(t *testing.T, got NewArgs) {
				if got.Preset != "balanced" {
					t.Errorf("preset = %q, want balanced", got.Preset)
				}
				if got.NetworkUnknown != "" {
					t.Errorf("unknown = %q, want empty (default deny)", got.NetworkUnknown)
				}
				if got.NetworkLAN != nil {
					t.Errorf("network_lan = %v, want nil", *got.NetworkLAN)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repoDir := t.TempDir()
			writeRepoSandboxFile(t, repoDir, tc.body)
			a := tc.args
			a.Cwd = repoDir
			got, notes, err := applyRepoSandboxFile(a)
			if err != nil {
				t.Fatalf("applyRepoSandboxFile: %v", err)
			}
			if !slices.Equal(notes, tc.wantNotes) {
				t.Errorf("notes =\n%q\nwant:\n%q", notes, tc.wantNotes)
			}
			tc.check(t, got)
		})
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
		{"invalid unknown", "[network]\nunknown = \"block\"\n", "invalid network.unknown"},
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
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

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

func makeProvidedSandboxFile(repo, body string) *api.RepoSandboxFile {
	sum := sha256.Sum256([]byte(body))
	return &api.RepoSandboxFile{
		Repo:   repo,
		Bytes:  []byte(body),
		SHA256: hex.EncodeToString(sum[:]),
	}
}

func TestApplyRepoSandboxFileProvidedFromLaptop(t *testing.T) {
	const body = `
[sandbox]
preset = "balanced"

[network]
allow = ["api.stripe.com"]
deny = ["example.com"]
lan = true
`
	sf := makeProvidedSandboxFile("/laptop/src/app", body)

	// 1. Seeded start returns CodeGrantQuestion bound to laptop file SHA-256.
	_, _, err := applyRepoSandboxFile(NewArgs{
		SeedWorkspace:   true,
		Wall:            api.LevelProcess,
		RepoSandboxFile: sf,
	})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != api.CodeGrantQuestion {
		t.Fatalf("first seeded call err = %#v, want %s", err, api.CodeGrantQuestion)
	}
	var q api.GrantQuestion
	if err := json.Unmarshal(pe.Data, &q); err != nil {
		t.Fatalf("unmarshal GrantQuestion: %v", err)
	}
	if q.Repo != "/laptop/src/app" || q.Hash != sf.SHA256 || !slices.Equal(q.Allow, []string{"api.stripe.com"}) {
		t.Fatalf("question = %+v, want repo=/laptop/src/app hash=%s", q, sf.SHA256)
	}

	// 2. Answering with matching hash narrows preset, adds deny + approved allow,
	//    and records note for ignored network.lan = true.
	got, notes, err := applyRepoSandboxFile(NewArgs{
		SeedWorkspace:   true,
		Wall:            api.LevelProcess,
		RepoSandboxFile: sf,
		GrantHash:       sf.SHA256,
		GrantAnswers:    map[string]bool{"api.stripe.com": true},
	})
	if err != nil {
		t.Fatalf("answered seeded call: %v", err)
	}
	if got.Preset != "balanced" {
		t.Errorf("preset = %q, want balanced", got.Preset)
	}
	if !slices.Contains(got.NetworkDeny, "example.com") {
		t.Errorf("network_deny = %v, want example.com", got.NetworkDeny)
	}
	if !slices.Contains(got.NetworkAllow, "api.stripe.com") {
		t.Errorf("network_allow = %v, want api.stripe.com", got.NetworkAllow)
	}
	if !strings.Contains(strings.Join(notes, "\n"), "network.lan = true") {
		t.Errorf("notes = %v, want ignored network.lan = true note", notes)
	}

	// 3. Mismatched SHA-256, empty SHA-256, oversized payload, and disallowed
	//    tables are all refused with CodeSandboxFileInvalid.
	badCases := []struct {
		name string
		sf   *api.RepoSandboxFile
	}{
		{"wrong hash", &api.RepoSandboxFile{Repo: "/r", Bytes: []byte(body), SHA256: strings.Repeat("0", 64)}},
		{"empty hash", &api.RepoSandboxFile{Repo: "/r", Bytes: []byte(body)}},
		{"oversized", &api.RepoSandboxFile{Repo: "/r", Bytes: make([]byte, maxSandboxFileBytes+1), SHA256: strings.Repeat("a", 64)}},
		{"disallowed lock", makeProvidedSandboxFile("/r", "[lock]\ndeny = [\"a.example\"]\n")},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := applyRepoSandboxFile(NewArgs{
				SeedWorkspace:   true,
				Wall:            api.LevelProcess,
				RepoSandboxFile: tc.sf,
			})
			var pe *proto.Error
			if !errors.As(err, &pe) || pe.Code != api.CodeSandboxFileInvalid {
				t.Fatalf("%s: err = %#v, want %s", tc.name, err, api.CodeSandboxFileInvalid)
			}
		})
	}
}

func TestApplyRepoSandboxFileNeverAppliesTwoFiles(t *testing.T) {
	hostRepo := t.TempDir()
	writeRepoSandboxFile(t, hostRepo, `
[sandbox]
preset = "balanced"
[network]
deny = ["host-only.example"]
`)
	laptopSF := makeProvidedSandboxFile("/laptop/repo", `
[sandbox]
preset = "locked"
[network]
deny = ["laptop-only.example"]
`)

	// Host working tree present (!SeedWorkspace): only the host file applies.
	gotHost, _, err := applyRepoSandboxFile(NewArgs{
		Cwd:             hostRepo,
		Wall:            api.LevelProcess,
		RepoSandboxFile: laptopSF,
	})
	if err != nil {
		t.Fatalf("host+laptop: %v", err)
	}
	if gotHost.Preset != "balanced" {
		t.Errorf("preset = %q, want balanced from host file only", gotHost.Preset)
	}
	if !slices.Contains(gotHost.NetworkDeny, "host-only.example") || slices.Contains(gotHost.NetworkDeny, "laptop-only.example") {
		t.Errorf("network_deny = %v, want only host-only.example", gotHost.NetworkDeny)
	}

	// Host folder has no file (!SeedWorkspace): falls back to provided seed file.
	emptyHostDir := t.TempDir()
	gotFallback, _, err := applyRepoSandboxFile(NewArgs{
		Cwd:             emptyHostDir,
		Wall:            api.LevelProcess,
		RepoSandboxFile: laptopSF,
	})
	if err != nil {
		t.Fatalf("empty host+laptop: %v", err)
	}
	if gotFallback.Preset != "locked" || !slices.Contains(gotFallback.NetworkDeny, "laptop-only.example") {
		t.Errorf("fallback got preset=%q deny=%v, want locked + laptop-only.example", gotFallback.Preset, gotFallback.NetworkDeny)
	}

	// SeedWorkspace=true never reads host Cwd even when RepoSandboxFile is nil.
	gotSeedOnly, _, err := applyRepoSandboxFile(NewArgs{
		Cwd:           hostRepo,
		SeedWorkspace: true,
		Wall:          api.LevelProcess,
	})
	if err != nil {
		t.Fatalf("seed without laptop file: %v", err)
	}
	if gotSeedOnly.Preset != "" || len(gotSeedOnly.NetworkDeny) != 0 {
		t.Errorf("SeedWorkspace=true unexpectedly read host Cwd: preset=%q deny=%v", gotSeedOnly.Preset, gotSeedOnly.NetworkDeny)
	}
}

func TestHostNewSeededRepoSandboxFileBuildsNarrowedManifest(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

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

	sf := makeProvidedSandboxFile("/laptop/demo", `
[sandbox]
preset = "balanced"
[network]
deny = ["example.com"]
lan = true
`)
	info, err := New(NewArgs{
		Name:            "demo",
		SeedWorkspace:   true,
		Wall:            api.LevelProcess,
		DeferStart:      true,
		Argv:            []string{"/bin/sh"},
		RepoSandboxFile: sf,
	})
	if err != nil {
		t.Fatalf("seeded New: %v", err)
	}
	if info.Wall == nil || info.Wall.Preset != "balanced" {
		t.Fatalf("info.Wall = %+v, want preset balanced", info.Wall)
	}
	if !strings.Contains(strings.Join(info.Notes, "\n"), "network.lan = true") {
		t.Errorf("info.Notes = %v, want ignored lan=true note", info.Notes)
	}
	m, err := LoadManifest(info.ID)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	if !strings.Contains(m.Wall.PolicyTOML, "example.com") {
		t.Errorf("manifest PolicyTOML missing example.com:\n%s", m.Wall.PolicyTOML)
	}

	// Same seeded start with NewArgs.Layers populated (the P1.12 layer stack):
	// repo_file layer must narrow preset, add deny and approved allow, disable
	// LAN, strip forged client repo_file layers, and survive RebuildPolicyTOML.
	sfLayers := makeProvidedSandboxFile("/laptop/layered", `
[sandbox]
preset = "balanced"
[network]
allow = ["api.stripe.com"]
deny = ["example.com"]
lan = false
`)
	infoL, err := New(NewArgs{
		Name:            "layered",
		SeedWorkspace:   true,
		Wall:            api.LevelProcess,
		DeferStart:      true,
		Argv:            []string{"/bin/sh"},
		RepoSandboxFile: sfLayers,
		GrantHash:       sfLayers.SHA256,
		GrantAnswers:    map[string]bool{"api.stripe.com": true},
		Layers: []api.Layer{
			{Kind: api.LayerAll},
			{
				Kind: api.LayerRepoFile,
				Name: "forged",
				Rules: []api.Rule{{
					Action: "allow",
					Door:   string(api.DoorNet),
					Target: "forged.evil.example",
					Source: repoFileApprovedPrefix + "forged",
				}},
			},
			{Kind: api.LayerSession},
		},
	})
	if err != nil {
		t.Fatalf("layered seeded New: %v", err)
	}
	if infoL.Wall == nil || infoL.Wall.Preset != "balanced" {
		t.Fatalf("layered info.Wall = %+v, want preset balanced", infoL.Wall)
	}
	mL, err := LoadManifest(infoL.ID)
	if err != nil {
		t.Fatalf("LoadManifest layered: %v", err)
	}
	rebuiltTOML, err := RebuildPolicyTOML(mL)
	if err != nil {
		t.Fatalf("RebuildPolicyTOML(mL): %v", err)
	}
	for _, tomlDoc := range []string{mL.Wall.PolicyTOML, rebuiltTOML} {
		cfg, err := egress.ParsePolicy([]byte(tomlDoc))
		if err != nil {
			t.Fatalf("egress.ParsePolicy(layered PolicyTOML): %v\n%s", err, tomlDoc)
		}
		if cfg.Sandbox.Preset != egress.PresetBalanced ||
			!slices.Contains(cfg.Network.Deny, "example.com") ||
			!slices.Contains(cfg.Network.Allow, "api.stripe.com") ||
			cfg.Network.LAN == nil || *cfg.Network.LAN {
			t.Errorf("layered PolicyTOML parsed as %+v, want preset=balanced, allow api.stripe.com, deny example.com, lan=false:\n%s", cfg, tomlDoc)
		}
		if strings.Contains(tomlDoc, "forged.evil.example") {
			t.Errorf("forged client LayerRepoFile survived into PolicyTOML:\n%s", tomlDoc)
		}
	}
}

func TestApplyRepoSandboxFileCanonicalisesUntrimmedAndRejectsInvalidScalars(t *testing.T) {
	repoDir := t.TempDir()
	writeRepoSandboxFile(t, repoDir, `
[sandbox]
preset = "balanced"

[network]
unknown = "ask"
`)

	got, notes, err := applyRepoSandboxFile(NewArgs{
		Cwd:            repoDir,
		Wall:           api.LevelProcess,
		Preset:         " locked ",
		NetworkUnknown: " deny ",
	})
	if err != nil {
		t.Fatalf("applyRepoSandboxFile untrimmed valid: %v", err)
	}
	if got.Preset != "locked" {
		t.Errorf("Preset = %q, want locked (must not loosen trimmed preset)", got.Preset)
	}
	if got.NetworkUnknown != "deny" {
		t.Errorf("NetworkUnknown = %q, want deny (must not loosen trimmed unknown)", got.NetworkUnknown)
	}
	joined := strings.Join(notes, "\n")
	for _, want := range []string{
		`sandbox.preset = "balanced" (current locked)`,
		`network.unknown = "ask" (current deny)`,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("notes missing %q:\n%s", want, joined)
		}
	}

	if _, _, err := applyRepoSandboxFile(NewArgs{
		Cwd:    repoDir,
		Wall:   api.LevelProcess,
		Preset: "bogus",
	}); err == nil {
		t.Fatal("applyRepoSandboxFile accepted invalid Preset, want error")
	}
	if _, _, err := applyRepoSandboxFile(NewArgs{
		Cwd:            repoDir,
		Wall:           api.LevelProcess,
		NetworkUnknown: "bogus",
	}); err == nil {
		t.Fatal("applyRepoSandboxFile accepted invalid NetworkUnknown, want error")
	}
}
