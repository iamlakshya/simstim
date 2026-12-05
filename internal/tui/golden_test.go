package tui

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

// screen is what the terminal shows, without colours or styles.
func plainScreen(m *Model) string {
	lines := strings.Split(ansi.Strip(m.render()), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " ")
	}
	return strings.Join(lines, "\n") + "\n"
}

func golden(t *testing.T, name string, m *Model) {
	t.Helper()
	got := plainScreen(m)
	for i, l := range strings.Split(strings.TrimSuffix(got, "\n"), "\n") {
		if w := ansi.StringWidth(l); w > m.width {
			t.Errorf("%s: line %d is %d cells wide, more than %d", name, i+1, w, m.width)
		}
	}
	if n := strings.Count(got, "\n"); n != m.height {
		t.Errorf("%s: %d lines, want %d", name, n, m.height)
	}
	path := filepath.Join("testdata", name+".golden")
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/tui -update to write it)", err)
	}
	if got != string(want) {
		t.Errorf("%s differs from %s:\n--- got\n%s--- want\n%s", name, path, got, want)
	}
}

// home is the lab on the hosts screen, with atlas-dev selected.
func home(t *testing.T, w, h int) *harness {
	hs := newHarness(t, labBackend(), w, h)
	hs.m.motion = false
	return hs
}

// sessions is the lab on atlas-dev's sessions.
func sessions(t *testing.T, w, h int) *harness {
	hs := home(t, w, h)
	hs.key("enter")
	return hs
}

var sizes = []struct{ w, h int }{{60, 20}, {80, 24}, {120, 36}}

func TestGolden(t *testing.T) {
	views := []struct {
		name  string
		setup func(t *testing.T, w, h int) *Model
	}{
		{"first_run", func(t *testing.T, w, h int) *Model {
			return newHarness(t, newFakeBackend(), w, h).m
		}},
		{"hosts", func(t *testing.T, w, h int) *Model { return home(t, w, h).m }},
		{"sessions", func(t *testing.T, w, h int) *Model {
			hs := sessions(t, w, h)
			hs.key("down")
			return hs.m
		}},
		{"sandbox_group", func(t *testing.T, w, h int) *Model {
			hs := sessions(t, w, h)
			hc := hs.m.hostByName("atlas-dev")
			if hc != nil && len(hc.sessions) > 0 {
				hc.sessions[0].Wall = &api.WallInfo{Level: "process", Driver: "process"}
				primary := hc.sessions[0]
				hc.sessions = append(hc.sessions,
					client.Session{
						ID: "sb-sh1", Name: primary.Name + "-sh", SandboxOf: primary.ID,
						Agent: "shell", Cwd: primary.Cwd, State: api.StateIdle, Alive: true,
						Since: primary.Since, CreatedAt: primary.CreatedAt.Add(time.Minute),
						Wall: primary.Wall,
					},
					client.Session{
						ID: "sb-ag2", Name: primary.Name + "-codex", SandboxOf: primary.ID,
						Agent: "codex", Cwd: primary.Cwd, State: api.StateWorking, Alive: true,
						Since: primary.Since, CreatedAt: primary.CreatedAt.Add(2 * time.Minute),
						Wall: primary.Wall,
					},
				)
				hs.m.syncSel()
			}
			return hs.m
		}},
		{"debug_mark", func(t *testing.T, w, h int) *Model {
			hs := sessions(t, w, h)
			hs.be.debugFile = "/state/debug/client-1.jsonl"
			hs.m.dbg.own, hs.m.dbg.until = true, hs.clock.Add(24*time.Minute)
			return hs.m
		}},
		{"ended", func(t *testing.T, w, h int) *Model { return endedLab(t, w, h).m }},
		{"all_sessions", func(t *testing.T, w, h int) *Model {
			hs := home(t, w, h)
			hs.m.openHost(nil)
			return hs.m
		}},
		{"offline", func(t *testing.T, w, h int) *Model {
			hs := home(t, w, h)
			hs.key("down", "enter")
			return hs.m
		}},
		{"empty_host", func(t *testing.T, w, h int) *Model {
			hs := home(t, w, h)
			hs.be.state["gcp-dev"].sessions = nil
			hs.m.hostByName("gcp-dev").sessions = nil
			hs.key("down", "down", "enter")
			return hs.m
		}},
		{"new_session", func(t *testing.T, w, h int) *Model {
			hs := home(t, w, h)
			hs.key("n")
			hs.typeText("claude ~/src/a")
			return hs.m
		}},
		{"new_session_form", func(t *testing.T, w, h int) *Model {
			hs := home(t, w, h)
			hs.key("n")
			hs.typeText("codex ~/src/app auth")
			hs.key("ctrl+f")
			return hs.m
		}},
		{"search", func(t *testing.T, w, h int) *Model {
			hs := home(t, w, h)
			hs.key("/")
			hs.typeText("te")
			return hs.m
		}},
		{"setup_skip", func(t *testing.T, w, h int) *Model {
			hs := home(t, w, h)
			hs.be.state["atlas-dev"].setupErr = api.CodeSetupOutside
			hs.key("n", "enter")
			return hs.m
		}},
		{"new_session_error", func(t *testing.T, w, h int) *Model {
			hs := home(t, w, h)
			hs.be.state["atlas-dev"].newErr = &client.UserError{Msg: "aider is not installed on this host", Hint: "Install it on the host, then try again."}
			hs.key("n", "enter")
			return hs.m
		}},
		{"delete", func(t *testing.T, w, h int) *Model {
			hs := sessions(t, w, h)
			hs.key("down", "d")
			return hs.m
		}},
		{"rename", func(t *testing.T, w, h int) *Model {
			hs := sessions(t, w, h)
			hs.key("r", "ctrl+u")
			hs.typeText("auth-v2")
			return hs.m
		}},
		{"search_empty", func(t *testing.T, w, h int) *Model {
			hs := sessions(t, w, h)
			hs.key("/")
			hs.typeText("xyz")
			return hs.m
		}},
		{"palette", func(t *testing.T, w, h int) *Model {
			hs := sessions(t, w, h)
			hs.key("ctrl+o")
			hs.typeText("ses")
			return hs.m
		}},
		{"palette_peek", func(t *testing.T, w, h int) *Model {
			hs := sessions(t, w, h)
			hs.key("ctrl+o")
			hs.typeText("peek")
			return hs.m
		}},
		{"help", func(t *testing.T, w, h int) *Model {
			hs := sessions(t, w, h)
			hs.key("?")
			return hs.m
		}},
		{"preview", func(t *testing.T, w, h int) *Model {
			hs := sessions(t, w, h)
			hs.key("space")
			return hs.m
		}},
		{"policy", func(t *testing.T, w, h int) *Model {
			hs := newHarness(t, policyTestBackend(), w, h)
			hs.m.motion = false
			hs.key("enter", "p")
			return hs.m
		}},
		{"details", func(t *testing.T, w, h int) *Model {
			hs := home(t, w, h)
			hs.key("i")
			return hs.m
		}},
		{"uneven_hosts", func(t *testing.T, w, h int) *Model { return unevenLab(t, w, h).m }},
		{"uneven_sessions", func(t *testing.T, w, h int) *Model {
			hs := unevenLab(t, w, h)
			hs.key("enter")
			return hs.m
		}},
		{"uneven_details", func(t *testing.T, w, h int) *Model {
			hs := unevenLab(t, w, h)
			hs.key("i")
			return hs.m
		}},
		{"notices", func(t *testing.T, w, h int) *Model {
			hs := sessions(t, w, h)
			hs.key("y")
			hs.m.toastErr(&client.UserError{Msg: "cannot reach aws-gpu: timed out", Hint: "ssh aws-gpu"})
			return hs.m
		}},
		{"quit", func(t *testing.T, w, h int) *Model {
			hs := home(t, w, h)
			hs.key("ctrl+c")
			return hs.m
		}},
		{"wizard_where", func(t *testing.T, w, h int) *Model {
			be := newFakeBackend()
			be.known = []string{"atlas-dev", "gcp-dev", "hetzner-1"}
			hs := newHarness(t, be, w, h)
			hs.key("a")
			hs.typeText("het")
			return hs.m
		}},
		{"wizard_test_failed", func(t *testing.T, w, h int) *Model {
			be := newFakeBackend()
			be.probeErr = &client.UserError{Msg: "cannot reach box: Permission denied (publickey).", Hint: "ssh box   (check that this works first)"}
			hs := newHarness(t, be, w, h)
			hs.key("a")
			hs.typeText("box")
			hs.key("enter")
			return hs.m
		}},
		{"wizard_install", func(t *testing.T, w, h int) *Model {
			be := newFakeBackend()
			be.probe = client.Platform{OS: "linux", Arch: "arm64"}
			hs := newHarness(t, be, w, h)
			hs.key("a")
			hs.typeText("pi@raspberry")
			hs.key("enter", "enter")
			return hs.m
		}},
		{"wizard_ready", func(t *testing.T, w, h int) *Model {
			be := newFakeBackend()
			be.probe = client.Platform{OS: "linux", Arch: "arm64"}
			hs := newHarness(t, be, w, h)
			hs.key("a")
			hs.typeText("pi@raspberry")
			hs.key("enter", "enter", "enter")
			return hs.m
		}},
		{"wizard_sandboxes", func(t *testing.T, w, h int) *Model {
			hs := newHarness(t, newFakeBackend(), w, h)
			wz := newWizard()
			wz.host = client.Host{Name: "box", SSH: "me@box", Trusted: true}
			wz.saved = true
			wz.step = wzSandboxes
			wz.sandboxAttempted = true
			probe := api.CapProbe{
				OS: "linux", Arch: "amd64", Kernel: "6.12.0", User: "me",
				UserManager: true, Linger: true, HasSetfacl: true, Sudo: true,
				KVM:   api.KVM{Present: true, Usable: false, Mode: "crw-rw----", Group: "kvm"},
				Bwrap: true, BwrapVersion: "0.11.0", LandlockABI: 6, Seccomp: true, UserNS: true,
				Walls: []api.WallProbe{
					{Driver: "chv", Level: api.LevelMicroVM, OK: false, Facts: map[string]string{"kvm": "present", "kvm_usable": "false"}},
					{Driver: "process", Level: api.LevelProcess, Version: "0.11.0", OK: true},
				},
			}
			rt := api.RuntimeStatus{Items: []api.RuntimeItem{{Kind: "vmm", Name: "cloud-hypervisor", Arch: "amd64"}}}
			wz.sandboxProbe = &probe
			wz.sandboxRT = rt
			wz.rootPlan = client.PlanRootSteps(probe, rt)
			wz.checks = sandboxProbeChecks(probe, rt, wz.rootPlan, false, 140*time.Millisecond)
			hs.m.modal = wz
			return hs.m
		}},
		{"wizard_root_step", func(t *testing.T, w, h int) *Model {
			hs := newHarness(t, newFakeBackend(), w, h)
			wz := newWizard()
			wz.host = client.Host{Name: "box", SSH: "me@box", Trusted: true}
			wz.saved = true
			wz.step = wzRootStep
			wz.sandboxAttempted = true
			probe := api.CapProbe{
				OS: "linux", Arch: "amd64", Kernel: "6.12.0", User: "me",
				UserManager: true, Linger: true, HasSetfacl: true, Sudo: true,
				KVM:   api.KVM{Present: true, Usable: false, Mode: "crw-rw----", Group: "kvm"},
				Bwrap: true, BwrapVersion: "0.11.0", LandlockABI: 6, Seccomp: true, UserNS: true,
				Walls: []api.WallProbe{
					{Driver: "chv", Level: api.LevelMicroVM, OK: false, Facts: map[string]string{"kvm": "present", "kvm_usable": "false"}},
					{Driver: "process", Level: api.LevelProcess, Version: "0.11.0", OK: true},
				},
			}
			rt := api.RuntimeStatus{Items: []api.RuntimeItem{{Kind: "vmm", Name: "cloud-hypervisor", Arch: "amd64"}}}
			wz.sandboxProbe = &probe
			wz.sandboxRT = rt
			wz.rootPlan = client.PlanRootSteps(probe, rt)
			hs.m.modal = wz
			return hs.m
		}},
	}
	for _, v := range views {
		for _, s := range sizes {
			name := fmt.Sprintf("%s_%dx%d", v.name, s.w, s.h)
			t.Run(name, func(t *testing.T) {
				golden(t, name, v.setup(t, s.w, s.h))
			})
		}
	}
}
