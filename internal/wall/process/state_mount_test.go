package process

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/iamlakshya/simstim/internal/wall/guestenv"
)

func TestValidateStateDirRefusesStartupPathsAndAncestors(t *testing.T) {
	refused := []string{
		".bashrc",
		".bash_logout",
		".zlogin",
		".zlogout",
		".kshrc",
		".cshrc",
		".tcshrc",
		".login",
		".claude",
		".claude/settings.json",
		".claude/settings.local.json",
		".config",
		".config/fish",
		".config/fish/config.fish",
		".config/fish/conf.d",
		".config/fish/conf.d/evil.fish",
		".gitconfig",
		".config/git",
		".config/git/config",
	}
	for _, rel := range refused {
		if err := guestenv.ValidateStateDir("process wall", rel); err == nil {
			t.Errorf("ValidateStateDir(%q) = nil, want refusal", rel)
		}
	}

	allowed := []string{
		".claude/projects",
		".codex/sessions",
		".codex/archived_sessions",
		".local/share/opencode",
		".config/opencode",
	}
	for _, rel := range allowed {
		if err := guestenv.ValidateStateDir("process wall", rel); err != nil {
			t.Errorf("ValidateStateDir(%q) = %v, want nil", rel, err)
		}
	}
}

func TestBuildPlanParentCacheDoesNotShadowChildStateDir(t *testing.T) {
	tmp := t.TempDir()
	rootfs := filepath.Join(tmp, "rootfs")
	ws := filepath.Join(tmp, "work")
	helper := filepath.Join(tmp, "helper")
	stateHost := filepath.Join(tmp, "state")
	cacheHost := filepath.Join(tmp, "caches")
	for _, d := range []string{rootfs, ws, stateHost, cacheHost} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(helper, []byte("bin"), 0o700); err != nil {
		t.Fatal(err)
	}

	plan, err := buildPlanWithFS(Spec{
		SessionID:      "order01",
		HelperExe:      helper,
		Rootfs:         rootfs,
		WorkspaceHost:  ws,
		WorkspaceGuest: "/work/repo",
		StateHost:      stateHost,
		StateDirs:      []string{".local/share/opencode", ".cache/shared"},
		CacheHost:      cacheHost,
		CacheDirs:      []string{".local/share", ".cache/shared"},
		BwrapPath:      "/usr/bin/bwrap",
	}, defaultPlanFS)
	if err != nil {
		t.Fatalf("buildPlanWithFS: %v", err)
	}

	cacheIdx := slices.Index(plan.Args, "/home/agent/.local/share")
	stateIdx := slices.Index(plan.Args, "/home/agent/.local/share/opencode")
	if cacheIdx < 0 || stateIdx < 0 {
		t.Fatalf("missing expected mounts in args: cacheIdx=%d stateIdx=%d args=%v", cacheIdx, stateIdx, plan.Args)
	}
	if cacheIdx >= stateIdx {
		t.Fatalf("parent cache mounted at arg %d after child state mount at arg %d (shadows agent state)", cacheIdx, stateIdx)
	}

	// Equal path in StateDirs and CacheDirs must mount from StateHost (state precedence).
	sharedIdx := slices.Index(plan.Args, "/home/agent/.cache/shared")
	if sharedIdx < 1 || plan.Args[sharedIdx-1] != filepath.Join(stateHost, ".cache", "shared") {
		t.Fatalf("shared path mounted from %q, want state host", plan.Args[sharedIdx-1])
	}
}
