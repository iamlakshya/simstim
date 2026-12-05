package process

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestBuildPlanMirroredNestedWorkspaceAndHome(t *testing.T) {
	tmp := t.TempDir()
	rootfs := filepath.Join(tmp, "rootfs")
	wsHost := filepath.Join(tmp, "work")
	stateHost := filepath.Join(tmp, "state")
	cacheHost := filepath.Join(tmp, "caches")
	helperExe := filepath.Join(tmp, "helper-bin")
	for _, d := range []string{rootfs, filepath.Join(rootfs, "usr"), filepath.Join(rootfs, "etc"), wsHost, stateHost, cacheHost} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(helperExe, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	plan, err := BuildPlan(Spec{
		SessionID:      "mirr0001",
		HelperExe:      helperExe,
		Rootfs:         rootfs,
		BwrapPath:      "/usr/bin/bwrap",
		WorkspaceHost:  wsHost,
		WorkspaceGuest: "/Users/me/src/app",
		GuestHome:      "/Users/me",
		StateHost:      stateHost,
		StateDirs:      []string{".claude/projects"},
		CacheHost:      cacheHost,
		CacheDirs:      []string{".cache/go-build"},
	})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}

	// Because /Users is absent from the sealed session rootfs, bwrap mounts each
	// top-level rootfs entry read-only onto its tmpfs / and seals / at the end.
	if findArgTriple(plan.Args, "--ro-bind", filepath.Join(rootfs, "usr"), "/usr") < 0 {
		t.Fatalf("missing per-entry rootfs /usr bind in args: %v", plan.Args)
	}
	if findArgPair(plan.Args, "--remount-ro", "/") < 0 {
		t.Fatalf("missing --remount-ro / for mirrored /Users root in args: %v", plan.Args)
	}
	if findArgPair(plan.Args, "--dir", "/Users") < 0 {
		t.Fatalf("missing --dir /Users parent dir in args: %v", plan.Args)
	}
	// Verify HOME tmpfs is mounted BEFORE nested workspace bind mount.
	tmpfsIdx := findArgPair(plan.Args, "--tmpfs", "/Users/me")
	wsIdx := findArgTriple(plan.Args, "--bind", wsHost, "/Users/me/src/app")
	if tmpfsIdx < 0 {
		t.Fatalf("missing --tmpfs /Users/me in args: %v", plan.Args)
	}
	if wsIdx < 0 {
		t.Fatalf("missing workspace bind mount in args: %v", plan.Args)
	}
	if tmpfsIdx >= wsIdx {
		t.Fatalf("--tmpfs /Users/me (%d) must precede workspace bind (%d)", tmpfsIdx, wsIdx)
	}
	if findArgTriple(plan.Args, "--setenv", "HOME", "/Users/me") < 0 {
		t.Fatalf("missing --setenv HOME /Users/me in args: %v", plan.Args)
	}
	if findArgPair(plan.Args, "--chdir", "/Users/me/src/app") < 0 {
		t.Fatalf("missing --chdir /Users/me/src/app in args: %v", plan.Args)
	}
	if findArgTriple(plan.Args, "--bind", filepath.Join(stateHost, ".claude/projects"), "/Users/me/.claude/projects") < 0 {
		t.Fatalf("missing StateDir bind under /Users/me in args: %v", plan.Args)
	}
	if findArgTriple(plan.Args, "--bind", filepath.Join(cacheHost, ".cache/go-build"), "/Users/me/.cache/go-build") < 0 {
		t.Fatalf("missing CacheDir bind under /Users/me in args: %v", plan.Args)
	}

	// Synthetic /etc/passwd must record /Users/me for agent.
	var passwd string
	for _, bd := range plan.BindData {
		if bd.Dest == "/etc/passwd" {
			passwd = string(bd.Data)
			break
		}
	}
	wantPasswd := "agent:x:1000:1000:agent:" + "/Users/me" + ":"
	if !strings.Contains(passwd, wantPasswd) {
		t.Fatalf("synthetic passwd missing custom home:\n%s", passwd)
	}

	// Landlock config must allow custom GuestHome and WorkspaceGuest.
	if !slices.Contains(plan.Landlock.RWDirs, "/Users/me") || !slices.Contains(plan.Landlock.RWDirs, "/Users/me/src/app") {
		t.Fatalf("landlock RWDirs = %v, want /Users/me and /Users/me/src/app", plan.Landlock.RWDirs)
	}

	// Linux laptop mirror under /home/dev stays on --ro-bind <rootfs> / and
	// overlays /home with a tmpfs remounted read-only after mounting /home/dev.
	linuxPlan, err := BuildPlan(Spec{
		SessionID:      "mirr0002",
		HelperExe:      helperExe,
		Rootfs:         rootfs,
		BwrapPath:      "/usr/bin/bwrap",
		WorkspaceHost:  wsHost,
		WorkspaceGuest: "/home/dev/src/app",
		GuestHome:      "/home/dev",
	})
	if err != nil {
		t.Fatalf("BuildPlan(/home/dev): %v", err)
	}
	if findArgTriple(linuxPlan.Args, "--ro-bind", rootfs, "/") < 0 {
		t.Fatalf("expected --ro-bind <rootfs> / for /home/dev, args: %v", linuxPlan.Args)
	}
	if findArgPair(linuxPlan.Args, "--tmpfs", "/home") < 0 || findArgPair(linuxPlan.Args, "--remount-ro", "/home") < 0 {
		t.Fatalf("expected /home tmpfs + remount-ro for /home/dev, args: %v", linuxPlan.Args)
	}

	// SeedStageHost mounts read-only under GuestRunDir()/seed-stage.
	seedStage := filepath.Join(tmp, "seed-stage")
	if err := os.MkdirAll(seedStage, 0o700); err != nil {
		t.Fatal(err)
	}
	seededPlan, err := BuildPlan(Spec{
		SessionID:      "mirr0003",
		HelperExe:      helperExe,
		Rootfs:         rootfs,
		BwrapPath:      "/usr/bin/bwrap",
		WorkspaceHost:  wsHost,
		WorkspaceGuest: "/Users/me/src/app",
		GuestHome:      "/Users/me",
		SeedStageHost:  seedStage,
	})
	if err != nil {
		t.Fatalf("BuildPlan with SeedStageHost: %v", err)
	}
	if findArgTriple(seededPlan.Args, "--ro-bind", seedStage, GuestRunDir()+"/seed-stage") < 0 {
		t.Fatalf("missing read-only seed-stage bind in args: %v", seededPlan.Args)
	}
	if _, err := BuildPlan(Spec{
		SessionID:      "mirr0004",
		HelperExe:      helperExe,
		Rootfs:         rootfs,
		BwrapPath:      "/usr/bin/bwrap",
		WorkspaceHost:  wsHost,
		WorkspaceGuest: "/work/app",
		SeedStageHost:  "relative/stage",
	}); err == nil {
		t.Fatal("expected relative SeedStageHost to be refused")
	}
}

func TestBuildPlanRefusesBadGuestPaths(t *testing.T) {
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
			_, err := BuildPlan(Spec{
				SessionID:      "bad00001",
				HelperExe:      helperExe,
				Rootfs:         rootfs,
				BwrapPath:      "/usr/bin/bwrap",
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

func findArgPair(args []string, a, b string) int {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == a && args[i+1] == b {
			return i
		}
	}
	return -1
}

func findArgTriple(args []string, a, b, c string) int {
	for i := 0; i+2 < len(args); i++ {
		if args[i] == a && args[i+1] == b && args[i+2] == c {
			return i
		}
	}
	return -1
}
