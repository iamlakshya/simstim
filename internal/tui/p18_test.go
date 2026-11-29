package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

func TestSessionRowWallMarksAndExposedDetailBadge(t *testing.T) {
	const osc52 = "\x1b]52;c;aGk=\x07"
	be := newFakeBackend()
	be.hosts = []client.Host{{Name: "devbox", SSH: "devbox", WallFloor: api.LevelGVisor}}
	be.state["devbox"] = &fakeHost{
		info: client.HostInfo{
			Distro: "Debian 13", CPUs: 4, DiskFree: 41 << 30,
			Agents: map[string]string{"claude": "/usr/bin/claude", "shell": "/bin/sh"},
			Walls: []api.WallProbe{
				{Driver: "process", Level: api.LevelProcess, OK: true},
				{Driver: "gvisor", Level: api.LevelGVisor, OK: true},
			},
		},
		sessions: []client.Session{
			{
				ID: "s1", Name: "vm-app", Agent: "claude", Cwd: "/work/app",
				State: api.StateWorking, Alive: true, Since: ago(time.Minute), CreatedAt: ago(2 * time.Minute),
				Wall:           &api.WallInfo{Level: api.LevelMicroVM, Driver: "chv"},
				ExposedSecrets: []string{"OPENAI_API_KEY" + osc52},
				Unknown:        "deny",
				Claimed:        true,
			},
			{
				ID: "s2", Name: "gv-app", Agent: "claude", Cwd: "/work/gv",
				State: api.StateWorking, Alive: true, Since: ago(2 * time.Minute), CreatedAt: ago(3 * time.Minute),
				Wall: &api.WallInfo{Level: api.LevelGVisor, Driver: "gvisor"},
			},
			{
				ID: "s3", Name: "proc-app", Agent: "claude", Cwd: "/work/proc",
				State: api.StateWorking, Alive: true, Since: ago(3 * time.Minute), CreatedAt: ago(4 * time.Minute),
				Wall: &api.WallInfo{Level: api.LevelProcess, Driver: "process"},
			},
			{
				ID: "s4", Name: "down-app", Agent: "shell", Cwd: "/home/dev",
				State: api.StateWorking, Alive: true, Since: ago(4 * time.Minute), CreatedAt: ago(5 * time.Minute),
				Wall: &api.WallInfo{Level: api.LevelNone, Driver: api.LevelNone, Floor: api.LevelGVisor, DowngradedFrom: api.LevelGVisor},
			},
			{
				ID: "s5", Name: "plain-app", Agent: "shell", Cwd: "/home/dev",
				State: api.StateIdle, Alive: true, Since: ago(5 * time.Minute), CreatedAt: ago(6 * time.Minute),
			},
		},
	}

	hs := newHarness(t, be, 120, 28)
	raw := hs.m.View().Content
	if strings.Contains(raw, "\x1b]52") {
		t.Fatalf("rendered TUI leaked raw OSC 52 from ExposedSecrets: %q", raw)
	}
	view := ansi.Strip(raw)
	for _, want := range []string{
		"▣ vm-app",
		"▤ gv-app",
		"□ proc-app",
		"! down-app",
		"  plain-app",
		"microvm",
		"exposed: OPENAI_API_KEY",
		"net: deny",
		"(claimed)",
	} {
		if !strings.Contains(view, want) {
			t.Errorf("walled sessions view missing %q:\n%s", want, view)
		}
	}
}

func TestHostRowsAndDetailsShowFloorLevelAndDiskRoom(t *testing.T) {
	be := newFakeBackend()
	be.hosts = []client.Host{
		{Name: "vm-box", SSH: "vm-box", WallFloor: api.LevelMicroVM},
		{Name: "degraded", SSH: "degraded", WallFloor: api.LevelGVisor},
	}
	be.state["vm-box"] = &fakeHost{
		latency: 10 * time.Millisecond,
		info: client.HostInfo{
			Distro: "Debian 13", Arch: "amd64", CPUs: 4, MemTotal: 16 << 30, DiskFree: 41 << 30,
			Version: "0.1.0", MemoryMax: 12 << 30,
			Agents: map[string]string{"claude": "/usr/bin/claude"},
			Walls: []api.WallProbe{
				{Driver: "process", Level: api.LevelProcess, OK: true},
				{Driver: "chv", Level: api.LevelMicroVM, OK: true},
			},
		},
		sessions: []client.Session{{ID: "s1", Name: "app", Agent: "claude", State: api.StateWorking, Alive: true, Since: ago(time.Minute), CreatedAt: ago(2 * time.Minute)}},
	}
	be.state["degraded"] = &fakeHost{
		latency: 15 * time.Millisecond,
		info: client.HostInfo{
			Distro: "Ubuntu 24.04", Arch: "amd64", CPUs: 2, DiskFree: 12 << 30,
			Agents: map[string]string{"shell": "/bin/sh"},
			Walls: []api.WallProbe{
				{Driver: "process", Level: api.LevelProcess, OK: true},
				{Driver: "gvisor", Level: api.LevelGVisor, OK: false},
			},
		},
	}

	hs := newHarness(t, be, 110, 28)
	view := ansi.Strip(hs.m.View().Content)
	for _, want := range []string{"microvm", "41 GiB free", "process (<gvisor)", "process (floor gvisor)"} {
		if !strings.Contains(view, want) {
			t.Errorf("hosts view missing %q:\n%s", want, view)
		}
	}

	// Open details sheet (i) on degraded host (row 0 alphabetically) -> shows Floor and below-floor Sandboxes line.
	hs.key("i")
	detView := ansi.Strip(hs.m.View().Content)
	for _, want := range []string{"Floor", "gvisor", "Sandboxes", "process (below floor gvisor)"} {
		if !strings.Contains(detView, want) {
			t.Errorf("degraded host details sheet missing %q:\n%s", want, detView)
		}
	}

	// Move to vm-box (row 1) -> detail bar shows floor microvm and details sheet shows microvm.
	hs.key("esc", "down")
	vmView := ansi.Strip(hs.m.View().Content)
	if !strings.Contains(vmView, "floor microvm") {
		t.Errorf("vm-box host detail missing 'floor microvm':\n%s", vmView)
	}
	hs.key("i")
	vmDet := ansi.Strip(hs.m.View().Content)
	for _, want := range []string{"Floor", "Sandboxes", "microvm"} {
		if !strings.Contains(vmDet, want) {
			t.Errorf("vm-box details sheet missing %q:\n%s", want, vmDet)
		}
	}
}

func TestEnterWakesStoppedSessionAndStopAndPolicyLogPaletteCommands(t *testing.T) {
	be := newFakeBackend()
	be.hosts = []client.Host{{Name: "devbox", SSH: "devbox", WallFloor: api.LevelProcess}}
	be.state["devbox"] = &fakeHost{
		info: client.HostInfo{Agents: map[string]string{"claude": "/usr/bin/claude"}},
		sessions: []client.Session{
			{
				ID: "s1", Name: "auth-fix", Agent: "claude", Cwd: "/work/app",
				State: api.StateWorking, Alive: true, Since: ago(time.Minute), CreatedAt: ago(2 * time.Minute),
				Wall: &api.WallInfo{Level: api.LevelProcess, Driver: "process"},
			},
		},
		policyLog: map[string][]api.PolicyLogEntry{
			"s1": {
				{Time: now.Add(-2 * time.Minute).Format(time.RFC3339), Event: "start", Door: "wall", Session: "s1", Wall: "process"},
				{Time: now.Add(-90 * time.Second).Format(time.RFC3339), Event: "egress", Session: "s1", Detail: `{"v":1,"kind":"net","host":"example.com","port":443,"mode":"splice","method":"CONNECT","status":200,"rule":"preset:open","decision":"allow"}`},
				{Time: now.Add(-time.Minute).Format(time.RFC3339), Event: "egress", Session: "s1", Detail: `{"v":1,"kind":"net","host":"169.254.169.254","port":80,"mode":"http","method":"GET","path":"/","status":403,"rule":"range","decision":"deny","why":"link-local and cloud metadata (RFC 3927)"}`},
			},
		},
	}

	hs := newHarness(t, be, 100, 28)

	// Open session: policy log from the command palette.
	hs.key("ctrl+o")
	hs.typeText("policy log")
	hs.key("enter")
	if _, ok := hs.m.modal.(*policyLogSheet); !ok {
		t.Fatalf("modal = %T, want *policyLogSheet", hs.m.modal)
	}
	logView := ansi.Strip(hs.m.View().Content)
	for _, want := range []string{"Policy log · auth-fix", "3 entries", "allow", "example.com:443", "CONNECT", "(preset:open)", "deny", "169.254.169.254:80", "GET /"} {
		if !strings.Contains(logView, want) {
			t.Errorf("policy log sheet missing %q:\n%s", want, logView)
		}
	}
	if strings.Contains(logView, `"kind":"net"`) {
		t.Errorf("policy log sheet leaked raw JSON:\n%s", logView)
	}
	hs.key("esc")

	// Run session: stop from the command palette.
	hs.key("ctrl+o")
	hs.typeText("session: stop")
	hs.key("enter")
	hasToast(t, hs.m, "Stopped auth-fix on devbox. Its work stays.")
	if got := be.state["devbox"].sessions[0].State; got != api.StateStopped {
		t.Fatalf("session state after stop = %q, want stopped", got)
	}

	// Footer hints on a stopped session offer "enter wake".
	stoppedView := ansi.Strip(hs.m.View().Content)
	if !strings.Contains(stoppedView, "enter wake") {
		t.Errorf("stopped session view missing 'enter wake':\n%s", stoppedView)
	}

	// Delete sheet on a walled session describes what goes.
	hs.key("d")
	delView := ansi.Strip(hs.m.View().Content)
	if !strings.Contains(delView, "process sandbox") || !strings.Contains(delView, "audit log") {
		t.Errorf("walled delete dialog missing sandbox details:\n%s", delView)
	}
	hs.key("esc")

	// Pressing Enter on the stopped session wakes it with "Waking auth-fix on devbox…" and attaches.
	hs.key("enter")
	hasToast(t, hs.m, "Waking auth-fix on devbox…")
	if len(be.attached) != 1 || be.attached[0].Session != "s1" {
		t.Fatalf("expected attach after waking stopped session, got %+v", be.attached)
	}
}
