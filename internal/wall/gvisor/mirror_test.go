package gvisor

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestBuildBundlePlanMirroredNestedWorkspaceAndHome(t *testing.T) {
	tmp := t.TempDir()
	bundleDir := filepath.Join(tmp, "bundle")
	rootfs := filepath.Join(tmp, "rootfs")
	wsHost := filepath.Join(tmp, "work")
	stateHost := filepath.Join(tmp, "state")
	cacheHost := filepath.Join(tmp, "caches")
	helperExe := filepath.Join(tmp, "helper-bin")
	for _, d := range []string{rootfs, wsHost, stateHost, cacheHost} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(helperExe, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	plan, err := BuildBundlePlan(bundleDir, Spec{
		SessionID:      "gvmirr01",
		SessionDir:     tmp,
		HelperExe:      helperExe,
		Rootfs:         rootfs,
		WorkspaceHost:  wsHost,
		WorkspaceGuest: "/Users/me/src/app",
		GuestHome:      "/Users/me",
		StateHost:      stateHost,
		StateDirs:      []string{".claude/projects"},
		CacheHost:      cacheHost,
		CacheDirs:      []string{".cache/go-build"},
	})
	if err != nil {
		t.Fatalf("BuildBundlePlan: %v", err)
	}
	if plan.Config.Process.Cwd != "/Users/me/src/app" {
		t.Fatalf("Process.Cwd = %q, want /Users/me/src/app", plan.Config.Process.Cwd)
	}
	if !slices.Contains(plan.Config.Process.Env, "HOME=/Users/me") {
		t.Fatalf("Process.Env missing mirrored HOME: %v", plan.Config.Process.Env)
	}

	homeIdx, claudeParentIdx, srcParentIdx, wsIdx, stateIdx, cacheIdx := -1, -1, -1, -1, -1, -1
	for i, m := range plan.Config.Mounts {
		switch m.Destination {
		case "/Users/me":
			if m.Type == "tmpfs" {
				homeIdx = i
			}
		case "/Users/me/.claude":
			if m.Type == "tmpfs" && slices.Contains(m.Options, "uid=1000") {
				claudeParentIdx = i
			}
		case "/Users/me/src":
			if m.Type == "tmpfs" && slices.Contains(m.Options, "uid=1000") {
				srcParentIdx = i
			}
		case "/Users/me/src/app":
			if m.Source == wsHost {
				wsIdx = i
			}
		case "/Users/me/.claude/projects":
			stateIdx = i
		case "/Users/me/.cache/go-build":
			cacheIdx = i
		}
	}
	if homeIdx < 0 || claudeParentIdx < 0 || srcParentIdx < 0 || wsIdx < 0 || stateIdx < 0 || cacheIdx < 0 {
		t.Fatalf("missing expected mounts (home=%d claudeParent=%d srcParent=%d ws=%d state=%d cache=%d)", homeIdx, claudeParentIdx, srcParentIdx, wsIdx, stateIdx, cacheIdx)
	}
	if homeIdx >= claudeParentIdx || claudeParentIdx >= stateIdx || srcParentIdx >= wsIdx {
		t.Fatalf("parent tmpfs mounts must precede child binds (home=%d claudeParent=%d state=%d srcParent=%d ws=%d)", homeIdx, claudeParentIdx, stateIdx, srcParentIdx, wsIdx)
	}

	passwd := string(plan.SyntheticEtc["passwd"])
	wantPasswd := "agent:x:1000:1000:agent:" + "/Users/me" + ":"
	if !strings.Contains(passwd, wantPasswd) {
		t.Fatalf("synthetic passwd missing custom home:\n%s", passwd)
	}

	// SeedStageHost binds read-only at <guestRun>/seed-stage.
	seedStage := filepath.Join(tmp, "seed-stage")
	if err := os.MkdirAll(seedStage, 0o700); err != nil {
		t.Fatal(err)
	}
	seededPlan, err := BuildBundlePlan(filepath.Join(tmp, "bundle-seeded"), Spec{
		SessionID:      "gvmirr02",
		SessionDir:     tmp,
		HelperExe:      helperExe,
		Rootfs:         rootfs,
		WorkspaceHost:  wsHost,
		WorkspaceGuest: "/Users/me/src/app",
		GuestHome:      "/Users/me",
		SeedStageHost:  seedStage,
	})
	if err != nil {
		t.Fatalf("BuildBundlePlan with SeedStageHost: %v", err)
	}
	var sawSeedMount bool
	for _, m := range seededPlan.Config.Mounts {
		if m.Destination == seededPlan.GuestRunDir+"/seed-stage" && m.Source == seedStage && slices.Contains(m.Options, "ro") {
			sawSeedMount = true
			break
		}
	}
	if !sawSeedMount {
		t.Fatalf("missing read-only seed-stage mount in gVisor config: %+v", seededPlan.Config.Mounts)
	}
	if _, err := BuildBundlePlan(filepath.Join(tmp, "bundle-badseed"), Spec{
		SessionID:      "gvmirr03",
		SessionDir:     tmp,
		HelperExe:      helperExe,
		Rootfs:         rootfs,
		WorkspaceHost:  wsHost,
		WorkspaceGuest: "/work/app",
		SeedStageHost:  "/etc",
	}); err == nil {
		t.Fatal("expected forbidden SeedStageHost /etc to be refused")
	}
}

func TestBuildBundlePlanRefusesBadGuestPaths(t *testing.T) {
	tmp := t.TempDir()
	rootfs := filepath.Join(tmp, "rootfs")
	wsHost := filepath.Join(tmp, "work")
	helperExe := filepath.Join(tmp, "helper-bin")
	for _, d := range []string{rootfs, wsHost} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name, home, ws string
	}{
		{"system_home", "/etc", "/work/app"},
		{"ws_equals_home", "/Users/me", "/Users/me"},
		{"home_inside_ws", "/Users/me/sub", "/Users/me"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := BuildBundlePlan(filepath.Join(tmp, tc.name), Spec{
				SessionID:      "gvbad001",
				SessionDir:     tmp,
				HelperExe:      helperExe,
				Rootfs:         rootfs,
				WorkspaceHost:  wsHost,
				WorkspaceGuest: tc.ws,
				GuestHome:      tc.home,
			})
			if err == nil {
				t.Fatalf("expected error for %s (%q, %q)", tc.name, tc.home, tc.ws)
			}
		})
	}
}
