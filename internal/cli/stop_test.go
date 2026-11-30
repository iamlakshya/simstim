package cli

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
)

func TestStopCommandLifecycle(t *testing.T) {
	newTestHost(t)
	id := newSession(t, "worker", "sleep", "60")

	out := okSaid(t, "stop", "box/worker")
	if want := "Stopped worker (" + id + ") on box. Resume it with " + brand.Name + " resume box/" + id + ".\n"; out != want {
		t.Fatalf("stop printed %q, want %q", out, want)
	}
	if s := sessionState(t, id); s != api.StateStopped {
		t.Fatalf("state after stop = %q, want %q", s, api.StateStopped)
	}
	if ls := ok(t, "ls"); !strings.Contains(ls, id) || !strings.Contains(ls, "stopped") {
		t.Fatalf("ls after stop = %q", ls)
	}

	// Stopping again is idempotent.
	again := okSaid(t, "stop", "box/worker")
	if want := "worker (" + id + ") on box is already stopped.\n"; again != want {
		t.Fatalf("second stop printed %q, want %q", again, want)
	}

	// stop --json outputs a v1 session JSON object.
	raw := ok(t, "stop", "box/worker", "--json")
	var obj map[string]any
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		t.Fatalf("stop --json invalid JSON: %v\n%s", err, raw)
	}
	if obj["v"] != float64(1) || obj["id"] != id || obj["state"] != api.StateStopped || obj["alive"] != false {
		t.Fatalf("stop --json = %+v", obj)
	}

	// Without a terminal, attach fails without waking the stopped session.
	failsWithHint(t, "attach needs a terminal", "send ", "attach", "box/worker")
	if s := sessionState(t, id); s != api.StateStopped {
		t.Fatalf("non-terminal attach woke stopped session: state = %q", s)
	}

	// host restore --all restores the stopped session.
	restored := ok(t, "host", "restore", "box", "--all")
	if !strings.Contains(restored, id) || !strings.Contains(restored, "restored") {
		t.Fatalf("host restore --all = %q", restored)
	}
	if s := sessionState(t, id); s == api.StateStopped {
		t.Fatalf("state after host restore --all = %q", s)
	}

	// Stop again, then resume brings it back.
	okSaid(t, "stop", "box/worker")
	res := okSaid(t, "resume", "box/worker", "--detach")
	if !strings.Contains(res, "Resumed box/"+id) {
		t.Fatalf("resume after stop = %q", res)
	}
	if s := sessionState(t, id); s == api.StateStopped {
		t.Fatalf("state after resume = %q", s)
	}

	// Destroy removes the session and its folder completely.
	okSaid(t, "kill", "box/worker")
	if _, err := os.Stat(paths.SessionDir(id)); !os.IsNotExist(err) {
		t.Fatalf("session folder still exists after kill: %v", err)
	}
	if ls := ok(t, "ls"); strings.Contains(ls, id) {
		t.Fatalf("ls still lists deleted session:\n%s", ls)
	}
}

func TestAttachWakesStoppedSession(t *testing.T) {
	newTestHost(t)
	m := startedRE.FindStringSubmatch(okSaid(t, "new", "box", "--detach", "--wall", "none", "--downgrade", "--name", "sleepy"))
	if m == nil {
		t.Fatal("new started no session")
	}
	id := m[1]
	okSaid(t, "stop", "box/"+id)
	if s := sessionState(t, id); s != api.StateStopped {
		t.Fatalf("state after stop = %q", s)
	}

	term, done := inTerminal(t, "attach", "box/"+id)
	term.WaitFor("\x1b[22;0t")
	term.Type("echo WOKE-$((3+4))\r")
	term.WaitFor("WOKE-7")
	term.Type("\x1c")
	if err := wait(t, done); err != nil {
		t.Fatal(err)
	}
	term.WaitFor("Detached. sleepy keeps running on box.")
}

func TestStopWithAnOldHelperAndMissingSession(t *testing.T) {
	newTestHost(t)
	id := newSession(t, "old", "sleep", "60")
	failsWithHint(t, `no session "nosuch" on box`, "ls box", "stop", "box/nosuch")

	old := host.Features
	host.Features = slices.DeleteFunc(slices.Clone(old), func(f string) bool { return f == "stop" })
	t.Cleanup(func() { host.Features = old })
	failsWithHint(t, "the helper on box is too old to stop a session", "host add box", "stop", "box/"+id)
}

func TestStopKeepMemoryCLIBehaviourAndDisplay(t *testing.T) {
	newTestHost(t)
	id := newSession(t, "unwalled", "sleep", "60")

	// 1. --keep-memory on a non-microvm session is refused cleanly with a Try hint.
	failsWithHint(t, "needs a microvm sandbox", "stop without --keep-memory", "stop", "--keep-memory", "box/"+id)

	// 2. Old helper without keep_memory feature fails with helper upgrade hint.
	oldFeat := host.Features
	host.Features = slices.DeleteFunc(slices.Clone(oldFeat), func(f string) bool { return f == api.FeatureKeepMemory })
	failsWithHint(t, "too old to keep memory on stop", "host upgrade box", "stop", "--keep-memory", "box/"+id)
	host.Features = oldFeat

	// 3. A memory-kept stopped microvm shows "stopped (memory kept)" in ls/show,
	// accepts idempotent stop --keep-memory, and discards saved memory on plain stop.
	mvID := host.NewID()
	now := time.Now().UTC()
	m := &host.Manifest{
		Schema: 1, ID: mvID, Name: "mv-kept", CreatedAt: now,
		Agent:  host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:    t.TempDir(),
		Limits: host.Limits{CPUs: 2, MemoryMax: 1 << 30},
		Status: host.Status{State: host.StateStopped, Since: now, Source: "user", Reason: "stopped with memory kept"},
		Wall:   &host.WallRecord{Level: api.LevelMicroVM, Driver: "chv", MemoryKept: true},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	stage := paths.SessionDir(mvID) + "/.memory-tmp-cli"
	if err := os.MkdirAll(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"config.json", "state.json", "memory-ranges"} {
		if err := os.WriteFile(stage+"/"+f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := host.InstallMemorySnapshot(mvID, stage, host.MemorySnapshotMeta{
		Driver: "chv", CPUs: 2, MemoryBytes: 1 << 30,
	}); err != nil {
		t.Fatal(err)
	}

	if ls := ok(t, "ls"); !strings.Contains(ls, "stopped (memory kept)") {
		t.Fatalf("ls missing stopped (memory kept):\n%s", ls)
	}
	if sh := ok(t, "show", "box/"+mvID); !strings.Contains(sh, "stopped (memory kept") || !strings.Contains(sh, "Memory snapshot") {
		t.Fatalf("show missing memory-kept status:\n%s", sh)
	}
	rawShow := ok(t, "show", "box/"+mvID, "--json")
	if !strings.Contains(rawShow, `"memory_kept": true`) {
		t.Fatalf("show --json missing memory_kept: true:\n%s", rawShow)
	}

	// Idempotent stop --keep-memory.
	idem := okSaid(t, "stop", "--keep-memory", "box/"+mvID)
	if !strings.Contains(idem, "already stopped (memory kept)") {
		t.Fatalf("idempotent stop --keep-memory = %q", idem)
	}

	// Plain stop discards the saved memory snapshot.
	disc := okSaid(t, "stop", "box/"+mvID)
	if !strings.Contains(disc, "Discarded saved memory") {
		t.Fatalf("plain stop on memory-kept = %q", disc)
	}
	if host.HasMemorySnapshot(mvID) {
		t.Fatal("memory snapshot still exists after plain stop")
	}
}

func TestConfigCheckIdleKeepMemory(t *testing.T) {
	newTestHost(t)
	writeConfigFiles(t,
		"[sandbox]\nidle_stop = \"30m\"\nidle_keep_memory = false\n[profiles.fast.sandbox]\nidle_keep_memory = true\n",
		"[[host]]\nname = \"box\"\nssh = \"dev@box\"\n[host.sandbox]\nidle_keep_memory = false\n",
	)
	out, errOut, code := runConfigCheckMain(t, "config", "check")
	if code != 0 || errOut != "" || strings.Count(out, "no problems") != 2 {
		t.Fatalf("config check idle_keep_memory: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
}
