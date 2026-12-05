package guestenv

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateStateDirRefusesStartupHooksAndGitConfig(t *testing.T) {
	for _, bad := range []string{
		"",
		"   ",
		"..",
		"../escape",
		"/abs/path",
		".bashrc",
		".profile",
		".config",
		".config/fish",
		".claude",
		".claude/settings.json",
		".gitconfig",
		".gitconfig/sub",
		".config/git",
		".config/git/config",
	} {
		if err := ValidateStateDir("test wall", bad); err == nil {
			t.Errorf("ValidateStateDir(%q) = nil, want error", bad)
		}
	}
	for _, okPath := range []string{
		".claude/projects",
		".codex/sessions",
		".local/share/opencode",
	} {
		if err := ValidateStateDir("test wall", okPath); err != nil {
			t.Errorf("ValidateStateDir(%q) = %v, want nil", okPath, err)
		}
	}
}

func TestValidateMountSpecRejectsForbiddenSources(t *testing.T) {
	rootfs := t.TempDir()
	ws := t.TempDir()
	state := t.TempDir()
	home := "/home/dev"
	homeFn := func() (string, error) { return home, nil }

	base := MountSpec{
		SessionID:      "s1",
		HelperExe:      "/usr/bin/helper",
		Rootfs:         rootfs,
		WorkspaceHost:  ws,
		WorkspaceGuest: "/work/app",
		StateHost:      state,
		StateDirs:      []string{".claude/projects"},
	}
	if err := ValidateMountSpec("test wall", base, os.Stat, homeFn); err != nil {
		t.Fatalf("valid MountSpec failed: %v", err)
	}

	badHome := base
	badHome.WorkspaceHost = home
	if err := ValidateMountSpec("test wall", badHome, os.Stat, homeFn); err == nil {
		t.Fatal("ValidateMountSpec accepted host HOME as workspace")
	}

	badState := base
	badState.StateHost = "/etc"
	if err := ValidateMountSpec("test wall", badState, os.Stat, homeFn); err == nil {
		t.Fatal("ValidateMountSpec accepted /etc as StateHost")
	}

	badExtra := base
	badExtra.ExtraRO = []PreparedMount{{Source: filepath.Clean(home), Dest: "/mnt/host"}}
	if err := ValidateMountSpec("test wall", badExtra, os.Stat, homeFn); err == nil {
		t.Fatal("ValidateMountSpec accepted host HOME in ExtraRO")
	}
}
