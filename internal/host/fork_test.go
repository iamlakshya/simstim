package host

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestForkArgvSelectionAndSafety(t *testing.T) {
	uuid := "11111111-2222-4333-8444-555555555555"

	t.Run("claude_uses_fork_session", func(t *testing.T) {
		cl, _ := agents.Find("claude")
		m := &Manifest{
			Name: "auth-fix",
			Agent: AgentInfo{
				Kind:           "claude",
				Argv:           []string{"/opt/host/claude", "--session-id", uuid},
				ForkArgv:       cl.Fork,
				ContinueArgv:   cl.Continue,
				AgentSessionID: uuid,
				IDSource:       "chosen",
				Hooks:          []string{"--settings", `{"hooks":{}}`},
			},
			Wall: &WallRecord{Level: api.LevelProcess, Driver: "process"},
		}
		argv, why, err := forkArgv(m)
		if err != nil {
			t.Fatalf("forkArgv: %v", err)
		}
		if !strings.Contains(why, uuid) {
			t.Errorf("why = %q, want session ID %s", why, uuid)
		}
		want := []string{"/opt/host/claude", "--resume", uuid, "--fork-session", "--settings", `{"hooks":{}}`}
		if !slices.Equal(argv, want) {
			t.Fatalf("argv = %v, want %v", argv, want)
		}
	})

	t.Run("codex_keeps_separator_before_id", func(t *testing.T) {
		cx, _ := agents.Find("codex")
		m := &Manifest{
			Name: "cx-work",
			Agent: AgentInfo{
				Kind:           "codex",
				Argv:           []string{"codex", "--no-daemon"},
				ForkArgv:       cx.Fork,
				ContinueArgv:   cx.Continue,
				AgentSessionID: uuid,
				IDSource:       "hook",
				Inline:         cx.Inline.Args,
			},
			Wall: &WallRecord{Level: api.LevelProcess, Driver: "process"},
		}
		argv, _, err := forkArgv(m)
		if err != nil {
			t.Fatalf("forkArgv: %v", err)
		}
		want := []string{"codex", "--no-daemon", "fork", "--no-alt-screen", "--", uuid}
		if !slices.Equal(argv, want) {
			t.Fatalf("argv = %v, want %v", argv, want)
		}
	})

	t.Run("agent_without_fork_uses_continue", func(t *testing.T) {
		ai, _ := agents.Find("aider")
		m := &Manifest{
			Name: "ai-work",
			Agent: AgentInfo{
				Kind:         "aider",
				Argv:         []string{"aider"},
				ContinueArgv: ai.Continue,
			},
			Wall: &WallRecord{Level: api.LevelProcess, Driver: "process"},
		}
		argv, why, err := forkArgv(m)
		if err != nil {
			t.Fatalf("forkArgv: %v", err)
		}
		if !strings.Contains(why, "continued") {
			t.Errorf("why = %q, want continued", why)
		}
		if !slices.Equal(argv, ai.Continue) {
			t.Fatalf("argv = %v, want %v", argv, ai.Continue)
		}
	})

	t.Run("malicious_hook_id_falls_back_to_continue", func(t *testing.T) {
		cl, _ := agents.Find("claude")
		m := &Manifest{
			Name: "bad-id",
			Agent: AgentInfo{
				Kind:           "claude",
				Argv:           []string{"claude"},
				ForkArgv:       cl.Fork,
				ContinueArgv:   cl.Continue,
				AgentSessionID: "--dangerously-skip-permissions",
				IDSource:       "hook",
			},
			Wall: &WallRecord{Level: api.LevelProcess, Driver: "process"},
		}
		argv, _, err := forkArgv(m)
		if err != nil {
			t.Fatalf("forkArgv: %v", err)
		}
		if !slices.Equal(argv, cl.Continue) {
			t.Fatalf("argv = %v, want fallback %v", argv, cl.Continue)
		}
	})

	t.Run("custom_test_agent_fork_script_expands_id", func(t *testing.T) {
		m := &Manifest{
			Name: "script-sess",
			Agent: AgentInfo{
				Kind:           "custom",
				Argv:           []string{"/tmp/test-agent.sh", "run"},
				ForkArgv:       []string{"/tmp/test-agent.sh", "fork", "{agent_session_id}"},
				AgentSessionID: "sess-42",
				IDSource:       "chosen",
			},
			Wall: &WallRecord{Level: api.LevelProcess, Driver: "process"},
		}
		argv, _, err := forkArgv(m)
		if err != nil {
			t.Fatalf("forkArgv: %v", err)
		}
		want := []string{"/tmp/test-agent.sh", "fork", "sess-42"}
		if !slices.Equal(argv, want) {
			t.Fatalf("argv = %v, want %v", argv, want)
		}
	})

	t.Run("untyped_danger_flag_refused", func(t *testing.T) {
		m := &Manifest{
			Name: "danger",
			Agent: AgentInfo{
				Kind:         "claude",
				Argv:         []string{"claude"},
				ContinueArgv: []string{"claude", "--dangerously-skip-permissions"},
			},
			Wall: &WallRecord{Level: api.LevelProcess, Driver: "process"},
		}
		_, _, err := forkArgv(m)
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != dangerRefused {
			t.Fatalf("err = %v, want %s", err, dangerRefused)
		}
	})
}

func TestForkUnwalledAndStoppedCountPartialNoRoom(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", filepath.Join(t.TempDir(), "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(t.TempDir(), "data"))
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())

	now := time.Now().UTC()
	// Unwalled session must fail with fork_unwalled.
	unwalled := &Manifest{
		Schema: 1, ID: "unwa2345", Name: "plain-sess", CreatedAt: now,
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Status: Status{State: StateStopped, Since: now},
	}
	if err := paths.EnsurePrivateDir(paths.SessionDir(unwalled.ID)); err != nil {
		t.Fatal(err)
	}
	if err := unwalled.Save(); err != nil {
		t.Fatal(err)
	}
	_, err := Fork(api.ForkArgs{ID: unwalled.ID, Count: 1})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "fork_unwalled" {
		t.Fatalf("fork unwalled err = %v, want fork_unwalled", err)
	}

	// Stopped walled session with --count 3 when room fits only 2 children.
	parentID := "para2345"
	parentWork := paths.WorkDir(parentID)
	if err := paths.EnsurePrivateDir(parentWork); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parentWork, "work.txt"), []byte("parent-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	parent := &Manifest{
		Schema: 1, ID: parentID, Name: "auth-fix", CreatedAt: now,
		Cwd:    "/work",
		Env:    []string{brand.Env("SESSION") + "=" + parentID, brand.Env("SANDBOX") + "=auth-fix"},
		Limits: Limits{MemoryMax: 1 << 30},
		Status: Status{State: StateStopped, Since: now},
		Pulled: []string{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		SeedHeads: map[string]string{
			"/work": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		},
		Agent: AgentInfo{
			Kind:           "custom",
			Argv:           []string{"/bin/sh", "-c", "echo parent"},
			ForkArgv:       []string{"/bin/sh", "-c", "echo forked {agent_session_id}"},
			AgentSessionID: "parent-agent-id",
			IDSource:       "chosen",
		},
		Wall: &WallRecord{
			Level:          api.LevelProcess,
			Driver:         "process",
			WorkspaceHost:  parentWork,
			WorkspaceGuest: "/work",
			Preset:         "balanced",
		},
	}
	if err := parent.Save(); err != nil {
		t.Fatal(err)
	}

	origLimit := admitMemoryLimit
	admitMemoryLimit = func() int64 { return 2 << 30 } // fits 2 x 1GiB, refuses 3rd
	defer func() { admitMemoryLimit = origLimit }()

	origSup := startSupervisor
	startSupervisor = func(m *Manifest) error {
		m.Run.HolderPID = os.Getpid()
		m.Run.AgentPID = os.Getpid()
		m.Status = Status{State: StateWorking, Since: time.Now().UTC(), Source: "start"}
		return m.Save()
	}
	defer func() { startSupervisor = origSup }()

	res, err := Fork(api.ForkArgs{ID: parentID, Count: 3, Name: "try"})
	if err != nil {
		t.Fatalf("Fork(--count 3): %v", err)
	}
	if len(res.Children) != 3 {
		t.Fatalf("len(Children) = %d, want 3", len(res.Children))
	}
	for i := range 2 {
		ch := res.Children[i]
		if ch.Session == nil || ch.Error != nil {
			t.Fatalf("child %d = %+v, want started session", i, ch)
		}
		if ch.Session.ForkOf != parentID || ch.Session.ForkOfName != "auth-fix" {
			t.Errorf("child %d ForkOf=%q ForkOfName=%q", i, ch.Session.ForkOf, ch.Session.ForkOfName)
		}
		cm, err := LoadManifest(ch.Session.ID)
		if err != nil {
			t.Fatalf("load child %d manifest: %v", i, err)
		}
		if !slices.Equal(cm.Pulled, parent.Pulled) || cm.SeedHeads["/work"] != parent.SeedHeads["/work"] {
			t.Errorf("child %d did not inherit Pulled/SeedHeads: %+v %+v", i, cm.Pulled, cm.SeedHeads)
		}
		if !cm.ForkPending {
			t.Errorf("child %d expected ForkPending=true before real supervisor clears it", i)
		}
		wantArgv := []string{"/bin/sh", "-c", "echo forked parent-agent-id"}
		if !slices.Equal(cm.Agent.Argv, wantArgv) {
			t.Errorf("child %d argv = %v, want %v", i, cm.Agent.Argv, wantArgv)
		}
		data, err := os.ReadFile(filepath.Join(paths.WorkDir(ch.Session.ID), "work.txt"))
		if err != nil || string(data) != "parent-data" {
			t.Errorf("child %d work.txt = %q err=%v", i, string(data), err)
		}
	}
	if res.Children[2].Error == nil || res.Children[2].Error.Code != "no_room" {
		t.Fatalf("child 2 = %+v, want no_room error", res.Children[2])
	}
}

func TestForkMemoryCPUsOverridesAndNoRoomHints(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", filepath.Join(t.TempDir(), "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(t.TempDir(), "data"))
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())

	const (
		mib      int64 = 1 << 20
		gib      int64 = 1 << 30
		hostACap int64 = 2979004416 // ~2.774 GiB session cap on host-a
	)

	origLimit := admitMemoryLimit
	admitMemoryLimit = func() int64 { return hostACap }
	t.Cleanup(func() { admitMemoryLimit = origLimit })

	origSup := startSupervisor
	startSupervisor = func(m *Manifest) error {
		m.Run.HolderPID = os.Getpid()
		m.Run.AgentPID = os.Getpid()
		m.Status = Status{State: StateWorking, Since: time.Now().UTC(), Source: "start"}
		return m.Save()
	}
	t.Cleanup(func() { startSupervisor = origSup })

	now := time.Now().UTC()
	boot := BootID()
	makeParent := func(id, name string, memMax int64, cpus int, state string) *Manifest {
		t.Helper()
		work := paths.WorkDir(id)
		if err := paths.EnsurePrivateDir(work); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(work, "work.txt"), []byte("from-"+name), 0o600); err != nil {
			t.Fatal(err)
		}
		m := &Manifest{
			Schema: 1, ID: id, Name: name, CreatedAt: now, UpdatedAt: now,
			Cwd:    "/work",
			Env:    []string{brand.Env("SESSION") + "=" + id, brand.Env("SANDBOX") + "=" + name},
			Limits: Limits{MemoryMax: memMax, CPUs: cpus},
			Run:    Runtime{BootID: boot},
			Status: Status{State: state, Since: now},
			Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh", "-c", "sleep 60"}},
			Wall: &WallRecord{
				Level:          api.LevelProcess,
				Driver:         "process",
				WorkspaceHost:  work,
				WorkspaceGuest: "/work",
				Preset:         "balanced",
			},
		}
		if state == StateWorking {
			m.Run.Unit = UnitName(id)
		}
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}
		return m
	}

	// 1. Validation rejects memory < 256M and CPUs < -1.
	parentStopped := makeParent("stpa2345", "default-src", hostACap, 2, StateStopped)
	if _, err := Fork(api.ForkArgs{ID: parentStopped.ID, MemoryMax: 128 * mib}); err == nil {
		t.Fatal("expected error for MemoryMax < 256M")
	} else {
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "memory_max" {
			t.Fatalf("small MemoryMax err = %v, want memory_max", err)
		}
	}
	if _, err := Fork(api.ForkArgs{ID: parentStopped.ID, CPUs: -2}); err == nil {
		t.Fatal("expected error for CPUs < -1")
	} else {
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "bad_cpus" {
			t.Fatalf("bad CPUs err = %v, want bad_cpus", err)
		}
	}

	// 2. Oversized --memory is refused with no_room (never silently shrunk),
	//    and suggests --memory <what fits> rather than fewer copies.
	if _, err := Fork(api.ForkArgs{ID: parentStopped.ID, MemoryMax: 4 * gib}); err == nil {
		t.Fatal("expected no_room for 4G fork on 2.8 GiB host")
	} else {
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != api.CodeNoRoom {
			t.Fatalf("oversized fork err = %v, want no_room", err)
		}
		if !strings.Contains(pe.Hint, "fork with --memory 2.7G") || strings.Contains(strings.ToLower(pe.Hint), "fewer copies") {
			t.Errorf("oversized fork hint = %q, want 'fork with --memory 2.7G' without 'fewer copies'", pe.Hint)
		}
	}

	// 3. Stopped default-limit session (2.8 GiB, 2 CPUs) forked with --count 2
	//    and --memory 1G --cpus 1 fits BOTH children with overridden limits.
	res, err := Fork(api.ForkArgs{ID: parentStopped.ID, Count: 2, Name: "fit", MemoryMax: 1 * gib, CPUs: 1})
	if err != nil {
		t.Fatalf("Fork(--count 2 --memory 1G --cpus 1): %v", err)
	}
	if len(res.Children) != 2 || res.Children[0].Session == nil || res.Children[1].Session == nil {
		t.Fatalf("unexpected children: %+v", res.Children)
	}
	for i, ch := range res.Children {
		cm, err := LoadManifest(ch.Session.ID)
		if err != nil {
			t.Fatalf("load child %d: %v", i, err)
		}
		if cm.Limits.MemoryMax != 1*gib || cm.Limits.MemoryAsked != 1*gib || cm.Limits.Declared != 1*gib {
			t.Errorf("child %d memory limits = %+v, want 1 GiB", i, cm.Limits)
		}
		if cm.Limits.CPUs != 1 || cm.Limits.CPUsAsked != 1 {
			t.Errorf("child %d CPU limits = %+v, want 1", i, cm.Limits)
		}
		// Clean up admitted children so later subcases start with an empty host.
		_ = removeSessionDir(paths.SessionDir(ch.Session.ID))
	}

	// 4. Stopped default-limit session forked with --count 2 (no --memory)
	//    inherits 2.8 GiB: child 1 fits, child 2 fails with no_room and says
	//    "fewer copies" because only the count is the problem.
	origUnitExists := unitCgroupExists
	activeUnits := map[string]bool{}
	unitCgroupExists = func(u string) bool { return activeUnits[u] }
	t.Cleanup(func() { unitCgroupExists = origUnitExists })

	res2, err := Fork(api.ForkArgs{ID: parentStopped.ID, Count: 2, Name: "def"})
	if err != nil {
		t.Fatalf("Fork(--count 2 default): %v", err)
	}
	if res2.Children[0].Session == nil || res2.Children[1].Error == nil || res2.Children[1].Error.Code != api.CodeNoRoom {
		t.Fatalf("default --count 2 = %+v, want child 0 started and child 1 no_room", res2.Children)
	}
	if !strings.Contains(res2.Children[1].Error.Hint, "fork with fewer copies") {
		t.Errorf("partial no_room hint = %q, want 'fork with fewer copies'", res2.Children[1].Error.Hint)
	}
	if cm, err := LoadManifest(res2.Children[0].Session.ID); err != nil || cm.Limits.MemoryMax != hostACap || cm.Limits.CPUs != 2 {
		t.Errorf("default child did not inherit source limits: manifest=%+v err=%v", cm, err)
	}
	_ = removeSessionDir(paths.SessionDir(res2.Children[0].Session.ID))

	// 5. Running default-limit session reserves all 2.8 GiB (0.0 GiB left):
	//    fork --count 2 fails on child 1 and must NOT suggest "fewer copies".
	runDef := makeParent("rund2345", "forksrc", hostACap, 2, StateWorking)
	activeUnits[runDef.Run.Unit] = true
	if _, err := Fork(api.ForkArgs{ID: runDef.ID, Count: 2}); err == nil {
		t.Fatal("expected no_room when running default-limit session fills host")
	} else {
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != api.CodeNoRoom {
			t.Fatalf("running default fork err = %v, want no_room", err)
		}
		if strings.Contains(strings.ToLower(pe.Hint), "fewer copies") {
			t.Errorf("0-room fork hint must not mention fewer copies: %q", pe.Hint)
		}
		if !strings.Contains(pe.Hint, "fork with --memory 1.3G") {
			t.Errorf("0-room running default fork hint = %q, want 'fork with --memory 1.3G'", pe.Hint)
		}
	}
	delete(activeUnits, runDef.Run.Unit)
	_ = removeSessionDir(paths.SessionDir(runDef.ID))

	// 6. Running 1.5 GiB session leaves ~1.274 GiB: default fork fails on child 1
	//    with `fork with --memory 1.2G` (no "fewer copies"), and --memory 1G fits!
	run15 := makeParent("runf2345", "medsrc", 1536*mib, 2, StateWorking)
	activeUnits[run15.Run.Unit] = true
	if _, err := Fork(api.ForkArgs{ID: run15.ID, Count: 1}); err == nil {
		t.Fatal("expected no_room when 1.5G child exceeds 1.274G room")
	} else {
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != api.CodeNoRoom {
			t.Fatalf("1.5G fork err = %v, want no_room", err)
		}
		if !strings.Contains(pe.Hint, "fork with --memory 1.2G") || strings.Contains(strings.ToLower(pe.Hint), "fewer copies") {
			t.Errorf("1.5G fork hint = %q, want 'fork with --memory 1.2G' without 'fewer copies'", pe.Hint)
		}
	}
	res3, err := Fork(api.ForkArgs{ID: run15.ID, Count: 1, Name: "smaller", MemoryMax: 1 * gib, CPUs: 1})
	if err != nil {
		t.Fatalf("Fork(running 1.5G with --memory 1G): %v", err)
	}
	if len(res3.Children) != 1 || res3.Children[0].Session == nil {
		t.Fatalf("smaller fork children = %+v, want 1 started child", res3.Children)
	}
	if cm, err := LoadManifest(res3.Children[0].Session.ID); err != nil || cm.Limits.MemoryMax != 1*gib || cm.Limits.CPUs != 1 {
		t.Errorf("smaller child limits = %+v err=%v, want 1 GiB / 1 CPU", cm, err)
	}
	_ = removeSessionDir(paths.SessionDir(res3.Children[0].Session.ID))
	delete(activeUnits, run15.Run.Unit)
	_ = removeSessionDir(paths.SessionDir(run15.ID))

	// 7. applyForkLimits with MemoryAuto resets MemoryAsked and uses auto default.
	autoParent := makeParent("auto2345", "custom-src", 1*gib, 1, StateStopped)
	autoParent.Limits.MemoryAsked = 1 * gib
	autoParent.Limits.CPUsAsked = 1
	childAuto, err := cloneManifestForFork(autoParent, "autc2345", "auto-child", []string{"/bin/sh"}, "test", now)
	if err != nil {
		t.Fatalf("cloneManifestForFork: %v", err)
	}
	applyForkLimits(childAuto, autoParent, api.MemoryAuto, api.CPUsAuto)
	if childAuto.Limits.MemoryAsked != 0 || childAuto.Limits.CPUsAsked != 0 || childAuto.Limits.CPUs != 2 {
		t.Errorf("MemoryAuto/CPUsAuto child limits = %+v, want asked=0 and default CPUs=2", childAuto.Limits)
	}
}
