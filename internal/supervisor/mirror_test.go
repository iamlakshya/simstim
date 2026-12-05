package supervisor

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
)

func TestBuildStartReqIncludesMirroredHomeFilesAndGitIdentity(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(tmp, "run"))
	if err := os.MkdirAll(filepath.Join(tmp, "run"), 0o700); err != nil {
		t.Fatal(err)
	}

	id := host.NewID()
	m := &host.Manifest{
		Schema: 1,
		ID:     id,
		Name:   "demo",
		Agent:  host.AgentInfo{Kind: "claude", Argv: []string{"claude"}},
		Cwd:    "/Users/me/src/demo/sub",
		Env:    []string{"HOME=/Users/me", "PATH=/usr/bin"},
		Wall: &host.WallRecord{
			Level:          "process",
			Driver:         "process",
			GuestHome:      "/Users/me",
			WorkspaceGuest: "/Users/me/src/demo",
		},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	if err := host.RefreshMirror(api.MirrorRefreshArgs{
		ID: id,
		HomeFiles: []api.HomeFile{
			{RelPath: ".claude/settings.json", Data: []byte(`{"theme":"dark"}`), Mode: 0o600},
			{RelPath: ".claude/commands/review.md", Data: []byte("check code"), Mode: 0o600},
		},
		HomeCleanDirs: []string{".claude/commands", ".claude/agents"},
		GitUserName:   "Alice Dev",
		GitUserEmail:  "alice@example.com",
	}); err != nil {
		t.Fatalf("RefreshMirror: %v", err)
	}
	reloaded, err := host.LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}

	s := &Supervisor{id: id, m: reloaded}
	req, err := s.buildStartReq(nil, nil)
	if err != nil {
		t.Fatalf("buildStartReq: %v", err)
	}
	if req.WorkspaceGuest != "/Users/me/src/demo" {
		t.Fatalf("WorkspaceGuest = %q, want /Users/me/src/demo", req.WorkspaceGuest)
	}
	if req.Cwd != "/Users/me/src/demo/sub" {
		t.Fatalf("Cwd = %q, want /Users/me/src/demo/sub", req.Cwd)
	}
	if req.GitUserName != "Alice Dev" || req.GitUserEmail != "alice@example.com" {
		t.Fatalf("Git identity = (%q, %q)", req.GitUserName, req.GitUserEmail)
	}
	if len(req.HomeCleanDirs) != 2 {
		t.Fatalf("HomeCleanDirs = %v", req.HomeCleanDirs)
	}
	if len(req.HomeFiles) != 2 || req.HomeFiles[0].RelPath != ".claude/commands/review.md" || req.HomeFiles[1].RelPath != ".claude/settings.json" {
		t.Fatalf("HomeFiles = %+v", req.HomeFiles)
	}
}

func TestMicroVMInitArgsEncodesMirroredPathsForCHVAndFirecracker(t *testing.T) {
	// Default paths add no extra flags.
	def := microVMInitArgs(&host.WallRecord{Driver: "chv", GuestHome: api.DefaultGuestHome, WorkspaceGuest: "/work"})
	if !slices.Equal(def, []string{"wall-init"}) {
		t.Fatalf("default initArgs = %v, want [wall-init]", def)
	}
	// Mirrored paths encode cleanly as two-token flags (no '=' so the Linux
	// kernel passes them in init's argv rather than envp) for both drivers.
	for _, drv := range []string{"chv", "firecracker"} {
		args := microVMInitArgs(&host.WallRecord{
			Driver:         drv,
			GuestHome:      "/Users/me",
			WorkspaceGuest: "/Users/me/src/app",
		})
		wantHome := base64.RawURLEncoding.EncodeToString([]byte("/Users/me"))
		wantWS := base64.RawURLEncoding.EncodeToString([]byte("/Users/me/src/app"))
		want := []string{"wall-init", "--guest-home-b64", wantHome, "--workspace-b64", wantWS}
		if !slices.Equal(args, want) {
			t.Fatalf("%s initArgs = %v, want %v", drv, args, want)
		}
	}
}
