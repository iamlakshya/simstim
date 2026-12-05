package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/proto"
)

func TestCheckGuestHomePath(t *testing.T) {
	got, err := CheckGuestHomePath("")
	if err != nil || got != DefaultGuestHome {
		t.Fatalf("empty CheckGuestHomePath = (%q, %v), want (%q, nil)", got, err, DefaultGuestHome)
	}
	for _, okPath := range []string{"/home/agent", "/home/dev", "/Users/me", "/Users/me/"} {
		clean, err := CheckGuestHomePath(okPath)
		if err != nil {
			t.Errorf("CheckGuestHomePath(%q) unexpected err: %v", okPath, err)
		}
		if strings.HasSuffix(clean, "/") {
			t.Errorf("CheckGuestHomePath(%q) = %q has trailing slash", okPath, clean)
		}
	}
	for _, bad := range []string{
		"relative/home",
		"/",
		"/etc",
		"/etc/passwd",
		"/usr/local",
		"/home",
		"/Users",
		"/work",
		"/work/app",
		"/home/dev/../other",
		"/home/dev" + ":extra",
		"/home/dev" + "\nroot",
		"/home/dev" + `\sub`,
		"/home/" + strings.Repeat("a", MaxGuestPathBytes),
	} {
		if _, err := CheckGuestHomePath(bad); err == nil {
			t.Errorf("CheckGuestHomePath(%q) succeeded, want error", bad)
		}
	}
}

func TestCheckGuestWorkspacePath(t *testing.T) {
	// Workspace nested inside laptop HOME is the normal case on laptops.
	got, err := CheckGuestWorkspacePath("/Users/me/src/app", "/Users/me")
	if err != nil || got != "/Users/me/src/app" {
		t.Fatalf("nested workspace = (%q, %v), want (/Users/me/src/app, nil)", got, err)
	}
	// Workspace outside HOME is also allowed.
	got, err = CheckGuestWorkspacePath("/srv/projects/app", "/home/dev")
	if err != nil || got != "/srv/projects/app" {
		t.Fatalf("outside workspace = (%q, %v), want (/srv/projects/app, nil)", got, err)
	}
	// Workspace equal to HOME or containing HOME must be refused.
	for _, tc := range []struct {
		ws, home string
	}{
		{"/Users/me", "/Users/me"},
		{"/Users/me/", "/Users/me"},
		{"/Users", "/Users/me"},
		{"/home/dev", "/home/dev/nested"},
		{"/etc/app", "/home/dev"},
		{"/Users/me/../etc", "/Users/me"},
		{"", "/Users/me"},
		{"/Users/me/" + strings.Repeat("b", MaxGuestPathBytes), "/Users/me"},
	} {
		if _, err := CheckGuestWorkspacePath(tc.ws, tc.home); err == nil {
			t.Errorf("CheckGuestWorkspacePath(%q, %q) succeeded, want error", tc.ws, tc.home)
		}
	}
}

func TestCheckGuestCwd(t *testing.T) {
	got, err := CheckGuestCwd("", "/Users/me/src/app")
	if err != nil || got != "/Users/me/src/app" {
		t.Fatalf("empty cwd = (%q, %v)", got, err)
	}
	got, err = CheckGuestCwd("/Users/me/src/app/pkg/sub", "/Users/me/src/app")
	if err != nil || got != "/Users/me/src/app/pkg/sub" {
		t.Fatalf("subdir cwd = (%q, %v)", got, err)
	}
	for _, bad := range []string{
		"/Users/me/src/app2",
		"/Users/me",
		"/Users/me/src/app/../other",
		"pkg/sub",
	} {
		if _, err := CheckGuestCwd(bad, "/Users/me/src/app"); err == nil {
			t.Errorf("CheckGuestCwd(%q) succeeded, want error", bad)
		}
	}
}

func TestCheckMirrorHomeRelPathAndValidation(t *testing.T) {
	for _, okRel := range []string{
		".claude/settings.json",
		".claude/CLAUDE.md",
		".claude/commands/review.md",
		".claude/agents/planner.md",
		".codex/config.toml",
	} {
		if _, err := CheckMirrorHomeRelPath(okRel); err != nil {
			t.Errorf("CheckMirrorHomeRelPath(%q) unexpected err: %v", okRel, err)
		}
	}
	for _, bad := range []string{
		"",
		".",
		"/etc/passwd",
		"../secret",
		".claude/../../etc/shadow",
		".bashrc",
		".profile",
		".bash_profile",
		".bash_login",
		".bash_logout",
		".zshrc",
		".zprofile",
		".zshenv",
		".zlogin",
		".zlogout",
		".kshrc",
		".cshrc",
		".tcshrc",
		".login",
		".config/fish/config.fish",
		".config/fish/conf.d/evil.fish",
		".ssh/id_ed25519",
		".aws/config",
		".gnupg/secring.gpg",
		".kube/config",
		".docker/config.json",
		".codex/auth.json",
		".claude/.credentials.json",
		".claude/credentials.json",
		".claude/commands/.env",
		".claude/commands/.env.prod",
		".claude/commands/server.pem",
		".claude/commands/token.key",
		".claude/commands/id_rsa",
		".netrc",
		".git-credentials",
		".npmrc",
		".pypirc",
	} {
		if _, err := CheckMirrorHomeRelPath(bad); err == nil {
			t.Errorf("CheckMirrorHomeRelPath(%q) succeeded, want refusal", bad)
		}
	}

	// Duplicate path refused.
	err := ValidateMirrorHomeFiles([]HomeFile{
		{RelPath: ".claude/settings.json", Data: []byte("{}")},
		{RelPath: ".claude/settings.json", Data: []byte("{}")},
	}, nil)
	if err == nil {
		t.Fatal("expected duplicate file error")
	}

	// Oversized file refused.
	err = ValidateMirrorHomeFiles([]HomeFile{
		{RelPath: ".claude/CLAUDE.md", Data: make([]byte, MaxMirrorHomeFileBytes+1)},
	}, nil)
	if err == nil {
		t.Fatal("expected oversized file error")
	}
}

func TestMaxMirrorHomePayloadFitsProtoFrame(t *testing.T) {
	// Build a maximum-allowed HomeFiles payload (MaxMirrorHomeTotalBytes raw)
	// and verify that base64 JSON encoding inside proto.TRequest frames stays
	// strictly below proto.MaxFrame with headroom for env, secrets and CA PEM.
	files := []HomeFile{
		{RelPath: ".claude/commands/a.md", Data: bytes.Repeat([]byte("a"), MaxMirrorHomeFileBytes), Mode: 0o600},
		{RelPath: ".claude/commands/b.md", Data: bytes.Repeat([]byte("b"), MaxMirrorHomeTotalBytes-MaxMirrorHomeFileBytes), Mode: 0o600},
	}
	if err := ValidateMirrorHomeFiles(files, []string{".claude/commands", ".claude/agents"}); err != nil {
		t.Fatalf("ValidateMirrorHomeFiles(max): %v", err)
	}
	over := append(append([]HomeFile(nil), files...), HomeFile{RelPath: ".claude/commands/c.md", Data: []byte("x")})
	if err := ValidateMirrorHomeFiles(over, nil); err == nil {
		t.Fatal("expected total-size limit error for MaxMirrorHomeTotalBytes+1")
	}

	for name, payload := range map[string]any{
		"session.start": SessionStartArgs{
			ID:            "abcd2345",
			HomeFiles:     files,
			HomeCleanDirs: []string{".claude/commands", ".claude/agents"},
		},
		"resume": ResumeArgs{
			ID:            "abcd2345",
			HomeFiles:     files,
			HomeCleanDirs: []string{".claude/commands", ".claude/agents"},
			GitUserName:   "Alice Dev",
			GitUserEmail:  "alice@example.com",
		},
		"mirror.refresh": MirrorRefreshArgs{
			ID:            "abcd2345",
			HomeFiles:     files,
			HomeCleanDirs: []string{".claude/commands", ".claude/agents"},
			GitUserName:   "Alice Dev",
			GitUserEmail:  "alice@example.com",
		},
	} {
		rawArgs, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal %s args: %v", name, err)
		}
		var buf bytes.Buffer
		w := proto.NewWriter(&buf)
		if err := w.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: name, Args: rawArgs}); err != nil {
			t.Fatalf("WriteJSON(%s) failed at max HomeFiles size: %v", name, err)
		}
		// Keep at least 1 MiB of headroom below proto.MaxFrame for env, secrets and CA PEM.
		const minHeadroom = 1 << 20
		if got := buf.Len(); got >= proto.MaxFrame-minHeadroom {
			t.Fatalf("%s frame size = %d bytes, want < %d (proto.MaxFrame=%d)", name, got, proto.MaxFrame-minHeadroom, proto.MaxFrame)
		}
	}
}

func TestParseMirrorPrivateAndCleanLeftOnLaptop(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"", MirrorPrivateSkip},
		{"  ", MirrorPrivateSkip},
		{"skip", MirrorPrivateSkip},
		{"SKIP", MirrorPrivateSkip},
		{"refuse", MirrorPrivateRefuse},
		{" Refuse ", MirrorPrivateRefuse},
	} {
		got, err := ParseMirrorPrivate(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ParseMirrorPrivate(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
	if _, err := ParseMirrorPrivate("copy"); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("ParseMirrorPrivate(copy) = %v, want error with Try: hint", err)
	}

	got := CleanLeftOnLaptop([]string{
		"certs\\dev.pem",
		"./.env.local",
		".env.local",
		"",
		"   ",
		"bad\nname.key",
		"../outside",
		"/abs.pem",
		"a/b.key",
	})
	want := []string{".env.local", "a/b.key", "certs/dev.pem"}
	if !slices.Equal(got, want) {
		t.Fatalf("CleanLeftOnLaptop = %v, want %v", got, want)
	}

	var many []string
	for i := range MaxLeftOnLaptop + 10 {
		many = append(many, fmt.Sprintf("f%03d.pem", i))
	}
	if capped := CleanLeftOnLaptop(many); len(capped) != MaxLeftOnLaptop {
		t.Fatalf("CleanLeftOnLaptop cap = %d, want %d", len(capped), MaxLeftOnLaptop)
	}
}

func TestValidateMirrorHomeFilesBoundsCleanDirs(t *testing.T) {
	okDirs := make([]string, MaxMirrorHomeCleanDirs)
	for i := range okDirs {
		okDirs[i] = fmt.Sprintf(".claude/dir-%03d", i)
	}
	if err := ValidateMirrorHomeFiles(nil, okDirs); err != nil {
		t.Fatalf("ValidateMirrorHomeFiles(MaxMirrorHomeCleanDirs) unexpected err: %v", err)
	}
	tooMany := append(slices.Clone(okDirs), ".claude/dir-overflow")
	if err := ValidateMirrorHomeFiles(nil, tooMany); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("ValidateMirrorHomeFiles(MaxMirrorHomeCleanDirs+1) = %v, want error with Try: hint", err)
	}
}
