package supervisor

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestBuildWallCommonSpecAndKeepWiring(t *testing.T) {
	home := testhome.TempDir(t, "wall-spec")
	t.Setenv("HOME", home)

	mMissing := &host.Manifest{
		ID:  "abcd1111",
		Cwd: "/tmp/my repo",
		Wall: &host.WallRecord{
			Keep: []string{".bash_history"},
		},
	}
	if _, err := buildWallCommonSpec(mMissing.ID, mMissing); err == nil {
		t.Fatal("buildWallCommonSpec with missing rootfs succeeded, want error")
	}
	if sb := NewGVisorSandbox(mMissing.ID, "/usr/bin/h", mMissing); sb == nil {
		t.Fatal("NewGVisorSandbox returned nil")
	} else if _, err := sb.Start(t.Context()); err == nil {
		t.Fatal("failingSandbox Start succeeded, want error")
	}

	m := &host.Manifest{
		ID:  "abcd2222",
		Cwd: "/tmp/my repo",
		Env: []string{"FOO=bar", "PATH=/custom/bin:/usr/bin"},
		Wall: &host.WallRecord{
			WorkspaceHost: "/tmp/copied-ws",
			StateDirs:     []string{".claude/projects"},
			CacheDirs:     []string{".npm/_cacache"},
			Keep:          []string{".bash_history", ".gitconfig"},
			ExtraRO:       []host.WallMount{{Source: "/data/ro", Dest: "/mnt/ro"}},
			ExtraRW:       []host.WallMount{{Source: "/data/rw", Dest: "/mnt/rw"}},
		},
	}
	common := assembleWallCommonSpec(m.ID, "/var/rootfs", m)
	wantKeepHost := filepath.Join(paths.SessionStateDir(m.ID), "_keep")
	gvSpec := gvisorSpecFromCommon(m.ID, "/usr/bin/helper", common)
	procSpec := processSpecFromCommon(m.ID, "/usr/bin/helper", common)

	if gvSpec.KeepHost != wantKeepHost || procSpec.KeepHost != wantKeepHost {
		t.Fatalf("KeepHost = (gv=%q, proc=%q), want %q", gvSpec.KeepHost, procSpec.KeepHost, wantKeepHost)
	}
	if !slices.Equal(gvSpec.KeepFiles, []string{".bash_history", ".gitconfig"}) || !slices.Equal(procSpec.KeepFiles, []string{".bash_history", ".gitconfig"}) {
		t.Fatalf("KeepFiles = (gv=%v, proc=%v), want [.bash_history .gitconfig]", gvSpec.KeepFiles, procSpec.KeepFiles)
	}
	if gvSpec.WorkspaceHost != "/tmp/copied-ws" || gvSpec.WorkspaceGuest != "/work/my_repo" {
		t.Fatalf("gvisor workspace = (%q, %q), want (/tmp/copied-ws, /work/my_repo)", gvSpec.WorkspaceHost, gvSpec.WorkspaceGuest)
	}
	if gvSpec.GuestPATH != "/custom/bin:/usr/bin" || procSpec.GuestPATH != "/custom/bin:/usr/bin" {
		t.Fatalf("GuestPATH = (gv=%q, proc=%q), want /custom/bin:/usr/bin", gvSpec.GuestPATH, procSpec.GuestPATH)
	}
	if !slices.Contains(gvSpec.ExtraEnv, brand.Env("GUEST_PROXY")+"=1") || !slices.Contains(gvSpec.ExtraEnv, brand.Env("GUEST_ISOLATED_PIDNS")+"=1") {
		t.Fatalf("gvisor ExtraEnv = %v, want GUEST_PROXY=1 and GUEST_ISOLATED_PIDNS=1", gvSpec.ExtraEnv)
	}
	// Mutating the manifest slices must not affect specs.
	m.Wall.Keep[0] = "mutated"
	if gvSpec.KeepFiles[0] != ".bash_history" {
		t.Fatalf("KeepFiles aliased manifest slice: %v", gvSpec.KeepFiles)
	}

	// ShareNet omits GUEST_PROXY=1 consistently for both walls.
	m.Wall.ShareNet = true
	commonNet := assembleWallCommonSpec(m.ID, "/var/rootfs", m)
	gvNet := gvisorSpecFromCommon(m.ID, "/usr/bin/helper", commonNet)
	procNet := processSpecFromCommon(m.ID, "/usr/bin/helper", commonNet)
	if slices.Contains(gvNet.ExtraEnv, brand.Env("GUEST_PROXY")+"=1") || slices.Contains(procNet.ExtraEnv, brand.Env("GUEST_PROXY")+"=1") {
		t.Fatalf("ShareNet ExtraEnv included GUEST_PROXY=1: gv=%v proc=%v", gvNet.ExtraEnv, procNet.ExtraEnv)
	}
}
