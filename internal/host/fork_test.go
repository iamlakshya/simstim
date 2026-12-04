package host

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/wall/chv"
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

func TestCloneOrSparseCopyAndDirTree(t *testing.T) {
	tmp := t.TempDir()
	srcFile := filepath.Join(tmp, "disk.img")
	f, err := os.Create(srcFile)
	if err != nil {
		t.Fatal(err)
	}
	const totalSize = 4 << 20
	if err := f.Truncate(totalSize); err != nil {
		t.Fatal(err)
	}
	headData := []byte("HEAD-DATA-BLOCK")
	tailData := []byte("TAIL-DATA-BLOCK")
	if _, err := f.WriteAt(headData, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(tailData, totalSize-int64(len(tailData))); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	dstFile := filepath.Join(tmp, "copy.img")
	ticks := 0
	if err := CloneOrSparseCopyFile(srcFile, dstFile, 0o600, func() error {
		ticks++
		return nil
	}); err != nil {
		t.Fatalf("CloneOrSparseCopyFile: %v", err)
	}
	if ticks == 0 {
		t.Error("expected onProgress to be invoked at least once")
	}
	got, err := os.ReadFile(dstFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != totalSize {
		t.Fatalf("copied size = %d, want %d", len(got), totalSize)
	}
	if !bytes.HasPrefix(got, headData) || !bytes.HasSuffix(got, tailData) {
		t.Fatal("copied sparse file head/tail mismatch")
	}

	// Aborted onProgress deletes partial destination file.
	abortDst := filepath.Join(tmp, "abort.img")
	errAbort := errors.New("renew failed")
	if err := CloneOrSparseCopyFile(srcFile, abortDst, 0o600, func() error { return errAbort }); !errors.Is(err, errAbort) {
		t.Fatalf("abort err = %v, want %v", err, errAbort)
	}
	if _, err := os.Stat(abortDst); !os.IsNotExist(err) {
		t.Fatalf("aborted destination file still exists: %v", err)
	}

	// CloneDirTree preserves regular files, subdirs, relative symlinks verbatim, and skips FIFOs.
	srcTree := filepath.Join(tmp, "src-tree")
	dstTree := filepath.Join(tmp, "dst-tree")
	if err := os.MkdirAll(filepath.Join(srcTree, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcTree, "sub", "note.txt"), []byte("hello"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../outside-secret", filepath.Join(srcTree, "escape-link")); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(srcTree, "pipe")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if err := CloneDirTree(srcTree, dstTree, nil); err != nil {
		t.Fatalf("CloneDirTree: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(dstTree, "sub", "note.txt"))
	if err != nil || string(b) != "hello" {
		t.Fatalf("copied file = %q err=%v", string(b), err)
	}
	linkTarget, err := os.Readlink(filepath.Join(dstTree, "escape-link"))
	if err != nil || linkTarget != "../outside-secret" {
		t.Fatalf("copied symlink = %q err=%v", linkTarget, err)
	}
	if _, err := os.Lstat(filepath.Join(dstTree, "pipe")); !os.IsNotExist(err) {
		t.Fatalf("FIFO should be skipped, stat err=%v", err)
	}
}

func TestAdmitSandboxNoRoomAndDraining(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", filepath.Join(t.TempDir(), "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(t.TempDir(), "data"))

	origLimit := admitMemoryLimit
	admitMemoryLimit = func() int64 { return 3 << 30 } // 3 GiB room
	defer func() { admitMemoryLimit = origLimit }()

	now := time.Now().UTC()
	boot := BootID()

	// Helper to write a manifest directly.
	saveM := func(m *Manifest) {
		t.Helper()
		if err := paths.EnsurePrivateDir(paths.SessionDir(m.ID)); err != nil {
			t.Fatal(err)
		}
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}
	}

	// Active starting walled session (1 GiB): counts.
	saveM(&Manifest{
		Schema: 1, ID: "live2345", Name: "live", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 1 << 30, Declared: 1 << 30},
		Run:    Runtime{BootID: boot},
		Status: Status{State: StateStarting, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})
	// Child session sharing sandbox (SandboxOf): must NOT count.
	saveM(&Manifest{
		Schema: 1, ID: "chld2345", Name: "live-sh", SandboxOf: "live2345", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 2 << 30, Declared: 2 << 30},
		Run:    Runtime{BootID: boot},
		Status: Status{State: StateStarting, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})
	// Old boot session: must NOT count.
	if boot != "" {
		saveM(&Manifest{
			Schema: 1, ID: "oldb2345", Name: "old", CreatedAt: now, UpdatedAt: now,
			Limits: Limits{MemoryMax: 2 << 30, Declared: 2 << 30},
			Run:    Runtime{BootID: "different-boot-id"},
			Status: Status{State: StateStarting, Since: now},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
		})
	}
	// Stopped session: must NOT count.
	saveM(&Manifest{
		Schema: 1, ID: "stop2345", Name: "stopped", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 2 << 30, Declared: 2 << 30},
		Run:    Runtime{BootID: boot},
		Status: Status{State: StateStopped, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})

	// Child 1 (1 GiB) fits (1 + 1 = 2 <= 3 GiB).
	c1 := &Manifest{
		Schema: 1, ID: "forka345", Name: "f-1", CreatedAt: now,
		Limits: Limits{MemoryMax: 1 << 30},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := admitSandbox(c1); err != nil {
		t.Fatalf("admit c1: %v", err)
	}
	if c1.Limits.Declared != 1<<30 {
		t.Fatalf("c1.Limits.Declared = %d, want %d", c1.Limits.Declared, 1<<30)
	}

	// Child 2 (microvm 1 GiB) needs 1 GiB + VMM reserve (> 1 GiB), so 2 + 1.13 > 3 -> no_room!
	c2 := &Manifest{
		Schema: 1, ID: "forkb345", Name: "f-2", CreatedAt: now,
		Limits: Limits{MemoryMax: 1 << 30},
		Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName},
	}
	err := admitSandbox(c2)
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "no_room" {
		t.Fatalf("admit microvm c2 err = %v, want no_room", err)
	}

	// Process child 2 (1 GiB) fits exactly (2 + 1 = 3 <= 3 GiB).
	c2p := &Manifest{
		Schema: 1, ID: "forkc345", Name: "f-2p", CreatedAt: now,
		Limits: Limits{MemoryMax: 1 << 30},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := admitSandbox(c2p); err != nil {
		t.Fatalf("admit c2p: %v", err)
	}

	// Child 3 (1 GiB) exceeds 3 GiB -> no_room.
	c3 := &Manifest{
		Schema: 1, ID: "forkd345", Name: "f-3", CreatedAt: now,
		Limits: Limits{MemoryMax: 1 << 30},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	err = admitSandbox(c3)
	if !errors.As(err, &pe) || pe.Code != "no_room" {
		t.Fatalf("admit c3 err = %v, want no_room", err)
	}

	// Drain mark refuses admission with draining.
	admitMemoryLimit = func() int64 { return 64 << 30 }
	unlock, lerr := lockPlace()
	if lerr != nil {
		t.Fatal(lerr)
	}
	if werr := writeDrainMark("maintenance"); werr != nil {
		unlock()
		t.Fatal(werr)
	}
	unlock()
	c4 := &Manifest{
		Schema: 1, ID: "forke345", Name: "f-4", CreatedAt: now,
		Limits: Limits{MemoryMax: 1 << 30},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	err = admitSandbox(c4)
	if !errors.As(err, &pe) || pe.Code != "draining" {
		t.Fatalf("admit while draining err = %v, want draining", err)
	}
}

func TestForkUnwalledAndStoppedCountPartialNoRoom(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", filepath.Join(t.TempDir(), "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(t.TempDir(), "data"))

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

func TestForkRewritesSeededWorkspaceAndMounts(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", filepath.Join(t.TempDir(), "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(t.TempDir(), "data"))

	parentID := "seed2345"
	childID := "seed6723"
	repo1Host := filepath.Join(paths.WorkDir(parentID), "api")
	repo2Host := filepath.Join(paths.WorkDir(parentID), "web")
	if err := paths.EnsurePrivateDir(repo1Host); err != nil {
		t.Fatal(err)
	}
	if err := paths.EnsurePrivateDir(repo2Host); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo1Host, "a.txt"), []byte("r1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo2Host, "b.txt"), []byte("r2"), 0o600); err != nil {
		t.Fatal(err)
	}

	parent := &Manifest{
		Schema: 1, ID: parentID, Name: "multi-seed", Cwd: "/work/api",
		SeedRepos: []api.SeedRepoRecord{
			{Name: "api", Dir: repo1Host, Branch: brand.Name + "/" + parentID + "/work", SeedHead: "1111111111111111111111111111111111111111"},
			{Name: "web", Dir: repo2Host, Branch: brand.Name + "/" + parentID + "/work", SeedHead: "2222222222222222222222222222222222222222"},
		},
		Wall: &WallRecord{
			Level:          api.LevelProcess,
			Driver:         "process",
			WorkspaceHost:  repo1Host,
			WorkspaceGuest: "/work/api",
			ExtraRW:        []WallMount{{Source: repo2Host, Dest: "/work/web"}},
			ExtraRO:        []WallMount{{Source: "/opt/agents/bin/claude", Dest: "/opt/agents/bin/claude", ReadOnly: true}},
		},
	}

	if err := CopyForkSessionData(parent, childID, nil); err != nil {
		t.Fatalf("CopyForkSessionData: %v", err)
	}
	child, err := cloneManifestForFork(parent, childID, "multi-seed-fork", []string{"/bin/sh"}, "test", time.Now().UTC())
	if err != nil {
		t.Fatalf("cloneManifestForFork: %v", err)
	}

	wantRepo1 := filepath.Join(paths.WorkDir(childID), "api")
	wantRepo2 := filepath.Join(paths.WorkDir(childID), "web")
	if child.Wall.WorkspaceHost != wantRepo1 {
		t.Fatalf("child WorkspaceHost = %q, want %q", child.Wall.WorkspaceHost, wantRepo1)
	}
	if child.SeedRepos[0].Dir != wantRepo1 || child.SeedRepos[0].Branch != brand.Name+"/"+childID+"/work" {
		t.Fatalf("child SeedRepos[0] = %+v", child.SeedRepos[0])
	}
	if child.SeedRepos[1].Dir != wantRepo2 || child.Wall.ExtraRW[0].Source != wantRepo2 {
		t.Fatalf("child repo2 = %+v mount=%+v", child.SeedRepos[1], child.Wall.ExtraRW[0])
	}
	if child.Wall.ExtraRO[0].Source != "/opt/agents/bin/claude" {
		t.Fatalf("external ExtraRO mount should stay unchanged: %+v", child.Wall.ExtraRO[0])
	}
	gdir1, head1, err := ResolvePullGuestRepo(child, "api")
	if err != nil || gdir1 != "/work/api" || head1 != parent.SeedRepos[0].SeedHead {
		t.Fatalf("ResolvePullGuestRepo(api) = (%q, %q, %v)", gdir1, head1, err)
	}
	gdir2, head2, err := ResolvePullGuestRepo(child, "web")
	if err != nil || gdir2 != "/work/web" || head2 != parent.SeedRepos[1].SeedHead {
		t.Fatalf("ResolvePullGuestRepo(web) = (%q, %q, %v)", gdir2, head2, err)
	}
	if b, err := os.ReadFile(filepath.Join(wantRepo1, "a.txt")); err != nil || string(b) != "r1" {
		t.Fatalf("copied repo1/a.txt = %q err=%v", string(b), err)
	}
	if b, err := os.ReadFile(filepath.Join(wantRepo2, "b.txt")); err != nil || string(b) != "r2" {
		t.Fatalf("copied repo2/b.txt = %q err=%v", string(b), err)
	}
}

func TestForkFailedChildStartStopsUnitAndCleansUp(t *testing.T) {
	t.Run("start_proc_error_stops_unit_and_removes_dir", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		t.Setenv("XDG_STATE_HOME", filepath.Join(t.TempDir(), "state"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(t.TempDir(), "data"))

		parentID := "fail2345"
		parentWork := paths.WorkDir(parentID)
		if err := paths.EnsurePrivateDir(parentWork); err != nil {
			t.Fatal(err)
		}
		parent := &Manifest{
			Schema: 1, ID: parentID, Name: "fail-src", Cwd: "/work",
			Limits: Limits{MemoryMax: 512 << 20},
			Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process", WorkspaceHost: parentWork, WorkspaceGuest: "/work"},
		}
		if err := parent.Save(); err != nil {
			t.Fatal(err)
		}

		var stoppedID, stoppedUnit string
		origStop := stopForkHolder
		stopForkHolder = func(id string, m *Manifest) error {
			stoppedID = id
			if m != nil {
				stoppedUnit = m.Run.Unit
			}
			return nil
		}
		defer func() { stopForkHolder = origStop }()

		origSup := startSupervisor
		startSupervisor = func(m *Manifest) error {
			m.Run.Unit = brand.Name + "-s-" + m.ID + ".service"
			return errors.New("socket never opened")
		}
		defer func() { startSupervisor = origSup }()

		_, err := Fork(api.ForkArgs{ID: parentID})
		if err == nil {
			t.Fatal("expected Fork error when child start fails")
		}
		if stoppedID == "" || stoppedUnit != brand.Name+"-s-"+stoppedID+".service" {
			t.Fatalf("stopForkHolder got id=%q unit=%q, want leaked unit stopped", stoppedID, stoppedUnit)
		}
		if _, statErr := os.Stat(paths.SessionDir(stoppedID)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("failed child dir still exists: %v", statErr)
		}
	})

	t.Run("errored_start_in_waitStarted_stops_unit_and_removes_dir", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		t.Setenv("XDG_STATE_HOME", filepath.Join(t.TempDir(), "state"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(t.TempDir(), "data"))

		parentID := "fail6723"
		parentWork := paths.WorkDir(parentID)
		if err := paths.EnsurePrivateDir(parentWork); err != nil {
			t.Fatal(err)
		}
		parent := &Manifest{
			Schema: 1, ID: parentID, Name: "fail-wait", Cwd: "/work",
			Limits: Limits{MemoryMax: 512 << 20},
			Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process", WorkspaceHost: parentWork, WorkspaceGuest: "/work"},
		}
		if err := parent.Save(); err != nil {
			t.Fatal(err)
		}

		var stoppedID, stoppedUnit string
		origStop := stopForkHolder
		stopForkHolder = func(id string, m *Manifest) error {
			stoppedID = id
			if m != nil {
				stoppedUnit = m.Run.Unit
			}
			return nil
		}
		defer func() { stopForkHolder = origStop }()

		origSup := startSupervisor
		startSupervisor = func(m *Manifest) error {
			m.Run.Unit = brand.Name + "-s-" + m.ID + ".service"
			m.Run.AgentPID = 0
			m.Status = Status{State: StateErrored, Since: time.Now().UTC(), Reason: "crash on start"}
			return m.Save()
		}
		defer func() { startSupervisor = origSup }()

		_, err := Fork(api.ForkArgs{ID: parentID})
		if err == nil {
			t.Fatal("expected Fork error when child enters StateErrored")
		}
		if stoppedID == "" || stoppedUnit != brand.Name+"-s-"+stoppedID+".service" {
			t.Fatalf("stopForkHolder got id=%q unit=%q, want errored unit stopped", stoppedID, stoppedUnit)
		}
		if _, statErr := os.Stat(paths.SessionDir(stoppedID)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("errored child dir still exists: %v", statErr)
		}
	})

	t.Run("stop_failure_retains_session_dir_and_surfaces_error", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		t.Setenv("XDG_STATE_HOME", filepath.Join(t.TempDir(), "state"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(t.TempDir(), "data"))

		parentID := "fail8912"
		parentWork := paths.WorkDir(parentID)
		if err := paths.EnsurePrivateDir(parentWork); err != nil {
			t.Fatal(err)
		}
		parent := &Manifest{
			Schema: 1, ID: parentID, Name: "fail-stop", Cwd: "/work",
			Limits: Limits{MemoryMax: 512 << 20},
			Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process", WorkspaceHost: parentWork, WorkspaceGuest: "/work"},
		}
		if err := parent.Save(); err != nil {
			t.Fatal(err)
		}

		var stoppedID string
		origStop := stopForkHolder
		stopForkHolder = func(id string, _ *Manifest) error {
			stoppedID = id
			return errors.New("unit refused to stop")
		}
		defer func() { stopForkHolder = origStop }()

		origSup := startSupervisor
		startSupervisor = func(m *Manifest) error {
			m.Run.Unit = brand.Name + "-s-" + m.ID + ".service"
			return errors.New("socket never opened")
		}
		defer func() { startSupervisor = origSup }()

		_, err := Fork(api.ForkArgs{ID: parentID})
		if err == nil || !strings.Contains(err.Error(), "unit refused to stop") {
			t.Fatalf("Fork err = %v, want surfaced stop error", err)
		}
		if stoppedID == "" {
			t.Fatal("stopForkHolder was not called")
		}
		if _, statErr := os.Stat(paths.SessionDir(stoppedID)); statErr != nil {
			t.Fatalf("failed child dir must be retained when stop fails: %v", statErr)
		}
	})
}

func TestForkStoppedCopyDeadlineAndReservationRefreshDuringStart(t *testing.T) {
	t.Run("stopped_parent_copy_enforces_forkCopyTimeout", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		t.Setenv("XDG_STATE_HOME", filepath.Join(t.TempDir(), "state"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(t.TempDir(), "data"))

		origTimeout := forkCopyTimeout
		forkCopyTimeout = time.Nanosecond
		t.Cleanup(func() { forkCopyTimeout = origTimeout })

		parent := &Manifest{
			Schema: 1, ID: "cpyt2345", Name: "copy-timeout",
			Wall: &WallRecord{Level: api.LevelProcess, Driver: "process"},
		}
		if err := paths.EnsurePrivateDir(paths.WorkDir(parent.ID)); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(paths.WorkDir(parent.ID), "a.txt"), []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond)

		origAlive := forkParentAliveFunc
		forkParentAliveFunc = func(string) bool { return false }
		t.Cleanup(func() { forkParentAliveFunc = origAlive })

		_, _, err := copyForkChildrenData(parent, []string{"cpyc2345"})
		if err == nil || !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("copyForkChildrenData err = %v, want timeout error", err)
		}
	})

	t.Run("refresher_stays_active_during_sequential_child_starts", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		t.Setenv("XDG_STATE_HOME", filepath.Join(t.TempDir(), "state"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(t.TempDir(), "data"))

		origLimit := admitMemoryLimit
		admitMemoryLimit = func() int64 { return 16 << 30 }
		t.Cleanup(func() { admitMemoryLimit = origLimit })

		origRefresh := forkReservationRefreshInterval
		forkReservationRefreshInterval = 15 * time.Millisecond
		t.Cleanup(func() { forkReservationRefreshInterval = origRefresh })

		parentID := "rfsh2345"
		parentWork := paths.WorkDir(parentID)
		if err := paths.EnsurePrivateDir(parentWork); err != nil {
			t.Fatal(err)
		}
		parent := &Manifest{
			Schema: 1, ID: parentID, Name: "refresh-seq", Cwd: "/work",
			Limits: Limits{MemoryMax: 512 << 20},
			Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process", WorkspaceHost: parentWork, WorkspaceGuest: "/work"},
		}
		if err := parent.Save(); err != nil {
			t.Fatal(err)
		}

		var secondUpdatedBefore, secondUpdatedDuring time.Time
		startCall := 0
		origSup := startSupervisor
		startSupervisor = func(m *Manifest) error {
			startCall++
			if startCall == 1 {
				// Find the second admitted child and observe its UpdatedAt advancing while child 1 boots.
				for _, cid := range listSessionIDs() {
					if cid == parentID || cid == m.ID {
						continue
					}
					if other, err := LoadManifest(cid); err == nil {
						secondUpdatedBefore = other.UpdatedAt
						time.Sleep(80 * time.Millisecond)
						if after, err := LoadManifest(cid); err == nil {
							secondUpdatedDuring = after.UpdatedAt
						}
					}
				}
			}
			m.Run.AgentPID = 1234 + startCall
			m.Status = Status{State: StateWorking, Since: time.Now().UTC()}
			return m.Save()
		}
		t.Cleanup(func() { startSupervisor = origSup })

		res, err := Fork(api.ForkArgs{ID: parentID, Count: 2})
		if err != nil {
			t.Fatalf("Fork(count=2): %v", err)
		}
		if len(res.Children) != 2 {
			t.Fatalf("children = %d, want 2", len(res.Children))
		}
		if !secondUpdatedDuring.After(secondUpdatedBefore) {
			t.Fatalf("second child UpdatedAt did not refresh during first child start: before=%v during=%v", secondUpdatedBefore, secondUpdatedDuring)
		}
	})
}

func TestForkClonesPolicyLayersExcludesOnceAndExpired(t *testing.T) {
	now := time.Now().UTC()
	future := now.Add(30 * time.Minute)
	past := now.Add(-5 * time.Minute)

	parent := &Manifest{
		Schema:       1,
		ID:           "lay23456",
		Name:         "layered-parent",
		Cwd:          "/work",
		RepoSections: []string{"github.com/org/app"},
		Agent:        AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Wall: &WallRecord{
			Level:          api.LevelProcess,
			Driver:         "process",
			WorkspaceHost:  "/tmp/parent",
			WorkspaceGuest: "/work",
			Profile:        "strict",
		},
		Layers: []api.Layer{
			{
				Kind: api.LayerAll,
				Lock: &api.Lock{Deny: []string{"locked.evil.example"}},
			},
			{
				Kind:    api.LayerProfile,
				Name:    "strict",
				Sandbox: &api.LayerSandbox{Preset: "locked"},
				Network: &api.LayerNetwork{Allow: []string{"profile.allowed.example"}},
			},
			{
				Kind: api.LayerSession,
				Rules: []api.Rule{
					{ID: "g111111", Action: "allow", Door: "net", Target: "persist.session.example", Layer: api.LayerSession},
					{ID: "g222222", Action: "allow", Door: "net", Target: "future.timed.example", Layer: api.LayerSession, ExpiresAt: &future},
					{ID: "g333333", Action: "allow", Door: "net", Target: "expired.timed.example", Layer: api.LayerSession, ExpiresAt: &past},
					{ID: "g444444", Action: "allow", Door: "net", Target: "once.only.example", Layer: api.LayerSession, Once: true},
				},
			},
		},
	}

	child, err := cloneManifestForFork(parent, "lay67234", "layered-fork", []string{"/bin/sh"}, "test", now)
	if err != nil {
		t.Fatalf("cloneManifestForFork: %v", err)
	}
	if !slices.Equal(child.RepoSections, parent.RepoSections) {
		t.Fatalf("RepoSections = %v, want %v", child.RepoSections, parent.RepoSections)
	}
	if len(child.Layers) != 3 || child.Policy == nil {
		t.Fatalf("child Layers=%d Policy=%v, want 3 layers and merged Policy", len(child.Layers), child.Policy)
	}
	// Merge a live egress hold-approved session grant alongside a live --once grant.
	merged, err := MergeLiveSessionRulesIntoLayers(child.Layers, []api.PolicyRule{
		{Action: "allow", Door: "net", Target: "live.hold.example", Layer: "session"},
		{Action: "allow", Door: "net", Target: "live.once.example", Layer: "session", Once: 1},
	}, now)
	if err != nil {
		t.Fatalf("MergeLiveSessionRulesIntoLayers: %v", err)
	}
	if err := ApplyForkPolicyLayers(child, merged); err != nil {
		t.Fatalf("ApplyForkPolicyLayers: %v", err)
	}

	tomlDoc, err := RebuildPolicyTOML(child)
	if err != nil {
		t.Fatalf("RebuildPolicyTOML(child): %v", err)
	}
	for _, want := range []string{"locked.evil.example", "profile.allowed.example", "persist.session.example", "live.hold.example"} {
		if !strings.Contains(tomlDoc, want) {
			t.Errorf("rebuilt child PolicyTOML missing %q:\n%s", want, tomlDoc)
		}
	}
	for _, forbid := range []string{"expired.timed.example", "once.only.example", "live.once.example"} {
		if strings.Contains(tomlDoc, forbid) {
			t.Errorf("rebuilt child PolicyTOML must exclude %q:\n%s", forbid, tomlDoc)
		}
	}
	// Active timed grant stays in the session layer for replayTimedSessionGrants.
	foundTimed := false
	for _, l := range child.Layers {
		if l.Kind != api.LayerSession {
			continue
		}
		for _, r := range l.Rules {
			if r.Target == "future.timed.example" && r.ExpiresAt != nil {
				foundTimed = true
			}
			if r.Target == "expired.timed.example" || r.Target == "once.only.example" || r.Target == "live.once.example" {
				t.Errorf("child session layer retained forbidden rule %+v", r)
			}
		}
	}
	if !foundTimed {
		t.Fatalf("child session layer lost active timed grant future.timed.example: %+v", child.Layers)
	}
}

func TestForkMemoryCPUsOverridesAndNoRoomHints(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", filepath.Join(t.TempDir(), "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(t.TempDir(), "data"))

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
