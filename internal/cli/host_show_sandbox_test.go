package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall"
)

func TestHostShowAndDoctorSandboxes(t *testing.T) {
	newTestHost(t)

	out, hints, err := runApart(t, "host", "doctor", "box")
	if err != nil {
		t.Fatalf("host doctor: %v", err)
	}
	if !strings.Contains(out, "Sandboxes on box:\n") || !strings.Contains(out, "Level now: ") {
		t.Errorf("host doctor lacks Sandboxes block:\nstdout:\n%s\nstderr:\n%s", out, hints)
	}

	rawJSON := okJSON(t, "host", "doctor", "box", "--json")
	checkJSON(t, "host doctor box --json", rawJSON, false)
	var d client.HostInfo
	if err := json.Unmarshal([]byte(rawJSON), &d); err != nil {
		t.Fatalf("decode host doctor --json: %v", err)
	}
	if d.Sandbox == nil || d.Sandbox.OS != runtime.GOOS || len(d.Sandbox.Walls) == 0 {
		t.Errorf("host doctor --json sandbox = %+v", d.Sandbox)
	}

	// Verify sandbox.probe wrote walls.json cache and left artefacts/incoming empty.
	cached, okCache := wall.ReadCache(paths.WallProbes(), host.BootID(), version.Version)
	if !okCache || len(cached) == 0 {
		t.Errorf("walls.json cache missing or invalid: ok=%v len=%d", okCache, len(cached))
	}
	if entries, err := os.ReadDir(paths.ArtefactsIncomingDir()); err == nil && len(entries) != 0 {
		t.Errorf("artefacts/incoming left temporary files behind: %+v", entries)
	}

	// host show prints saved settings, sandbox block and wall drivers.
	showOut, _, err := runApart(t, "host", "show", "box")
	if err != nil {
		t.Fatalf("host show: %v", err)
	}
	for _, want := range []string{"box\n", "Target", "Sandboxes on box:", "Wall drivers on box:", "process"} {
		if !strings.Contains(showOut, want) {
			t.Errorf("host show lacks %q:\n%s", want, showOut)
		}
	}

	showJSON := okJSON(t, "host", "show", "box", "--json")
	checkJSON(t, "host show box --json", showJSON, false)
	var obj map[string]any
	if err := json.Unmarshal([]byte(showJSON), &obj); err != nil {
		t.Fatalf("decode host show --json: %v", err)
	}
	if obj["reachable"] != true || obj["sandbox"] == nil {
		t.Errorf("host show --json = %+v", obj)
	}
}

func TestPrintHostSandboxSectionErrors(t *testing.T) {
	h := client.Host{Name: "box"}

	t.Run("old helper without sandbox feature", func(t *testing.T) {
		var rows, hints bytes.Buffer
		printHostSandboxSection(&rows, &hints, h, false, nil, nil)
		if !strings.Contains(rows.String(), "too old for sandboxes") {
			t.Errorf("rows =\n%s", rows.String())
		}
		if !strings.Contains(hints.String(), brand.Name+" host upgrade box") {
			t.Errorf("hints =\n%s", hints.String())
		}
	})

	t.Run("sandbox feature present but CapProbe failed", func(t *testing.T) {
		var rows, hints bytes.Buffer
		printHostSandboxSection(&rows, &hints, h, true, nil, context.DeadlineExceeded)
		if strings.Contains(rows.String(), "too old for sandboxes") {
			t.Errorf("misreported probe failure as old helper:\n%s", rows.String())
		}
		if !strings.Contains(rows.String(), "sandbox probe failed:") {
			t.Errorf("rows =\n%s", rows.String())
		}
		if !strings.Contains(hints.String(), "Try:") {
			t.Errorf("hints =\n%s", hints.String())
		}
	})
}

// A persisted SSH ControlMaster opened before `sudo usermod -aG kvm` keeps the
// old supplementary groups in sshd-session until retired. Verify that host
// doctor retires the master up front with `ssh -O stop` (keeping live sessions
// open), and that host show and host set retire and retry automatically when
// CapProbe reports stale kvm group membership.
func TestHostSandboxRefreshesStaleSSHControlMaster(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake ssh is a POSIX shell script and Windows does not share SSH ControlMasters")
	}
	_, tr := withFake(t, nil)
	// Keep XDG_CACHE_HOME short enough for client.ControlDir() on macOS and Linux.
	cacheDir := testhome.TempDir(t, "cm")
	t.Setenv("XDG_CACHE_HOME", cacheDir)
	if client.ControlDir() == "" {
		t.Fatalf("ControlDir is empty for cacheDir %q", cacheDir)
	}

	binDir := t.TempDir()
	sshLog := filepath.Join(binDir, "ssh.log")
	stoppedMarker := filepath.Join(binDir, "master-stopped")
	script := "#!/bin/sh\n" +
		`printf '%s\n' "$*" >> "` + sshLog + "\"\n" +
		`case " $* " in *" -O stop -- box"*) : > "` + stoppedMarker + `"; exit 0;; *" -O "*) exit 0;; esac` + "\n" +
		"exit 0\n"
	if err := os.WriteFile(filepath.Join(binDir, "ssh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("NO_COLOR", "1")

	h := client.Host{
		Name:    "box",
		SSH:     "box",
		Machine: &client.Machine{Provider: "fake", ID: "fake-box"},
	}
	if err := client.SaveHosts(context.Background(), []client.Host{h}); err != nil {
		t.Fatal(err)
	}

	staleProbe := api.CapProbe{
		OS: "linux", Arch: "amd64", Kernel: "6.12.118+deb13-cloud-amd64",
		User: "admin",
		KVM: api.KVM{
			Present:        true,
			Usable:         false,
			Mode:           "crw-rw----",
			Group:          "kvm",
			InGroup:        true,
			InGroupNow:     false,
			InGroupManager: true,
		},
		Bwrap: true, BwrapVersion: "0.11.0", LandlockABI: 6, Seccomp: true, UserNS: true,
		Walls: []api.WallProbe{
			{Driver: "chv", Level: api.LevelMicroVM, OK: false, Reason: "/dev/kvm is not accessible to admin (open /dev/kvm: permission denied)"},
			{Driver: "gvisor", Level: api.LevelGVisor, Version: "release-20261123.1", OK: true, Facts: map[string]string{"platform": "systrap", "runsc": "/opt/runsc"}},
			{Driver: "process", Level: api.LevelProcess, Version: "0.11.0", OK: true},
		},
	}
	freshProbe := staleProbe
	freshProbe.KVM.Usable = true
	freshProbe.KVM.InGroupNow = true
	freshProbe.Walls = []api.WallProbe{
		{Driver: "chv", Level: api.LevelMicroVM, Version: "55.0", OK: true},
		{Driver: "gvisor", Level: api.LevelGVisor, Version: "release-20261123.1", OK: true, Facts: map[string]string{"platform": "systrap", "runsc": "/opt/runsc"}},
		{Driver: "process", Level: api.LevelProcess, Version: "0.11.0", OK: true},
	}

	tr.Features = []string{"sandbox"}
	tr.Answers = map[string]any{}
	tr.OnRequest = func(op string) {
		if op != "sandbox.probe" {
			return
		}
		if _, err := os.Stat(stoppedMarker); err == nil {
			tr.SetAnswer("sandbox.probe", freshProbe)
		} else {
			tr.SetAnswer("sandbox.probe", staleProbe)
		}
	}

	t.Run("host doctor retires persisted SSH master before probing", func(t *testing.T) {
		_ = os.Remove(stoppedMarker)
		_ = os.Remove(sshLog)

		out, hints, err := runApart(t, "host", "doctor", "box")
		if err != nil {
			t.Fatalf("host doctor: %v\nstdout:\n%s\nstderr:\n%s", err, out, hints)
		}
		if !strings.Contains(out, "✓ /dev/kvm present") || !strings.Contains(out, "✓ Cloud Hypervisor 55.0") || !strings.Contains(out, "Level now: microvm.") {
			t.Errorf("host doctor did not report fresh microvm access:\nstdout:\n%s\nstderr:\n%s", out, hints)
		}
		if strings.Contains(out, "/dev/kvm not open") || strings.Contains(out, "Level now: gvisor") {
			t.Errorf("host doctor reported stale KVM state:\n%s", out)
		}
		logBytes, err := os.ReadFile(sshLog)
		if err != nil || !strings.Contains(string(logBytes), "-O stop -- box") {
			t.Errorf("host doctor did not retire SSH master with -O stop -- box: err=%v log=%q", err, logBytes)
		}
		if strings.Contains(string(logBytes), "-O exit") {
			t.Errorf("host doctor should use -O stop, not -O exit (which drops active sessions): %q", logBytes)
		}
	})

	t.Run("host show retries on a fresh SSH session only when KVM group is stale", func(t *testing.T) {
		_ = os.Remove(stoppedMarker)
		_ = os.Remove(sshLog)

		out, hints, err := runApart(t, "host", "show", "box")
		if err != nil {
			t.Fatalf("host show: %v\nstdout:\n%s\nstderr:\n%s", err, out, hints)
		}
		if !strings.Contains(out, "✓ /dev/kvm present") || !strings.Contains(out, "✓ Cloud Hypervisor 55.0") || !strings.Contains(out, "Level now: microvm.") {
			t.Errorf("host show did not recover after stale group probe:\nstdout:\n%s\nstderr:\n%s", out, hints)
		}
		if b, _ := os.ReadFile(sshLog); !strings.Contains(string(b), "-O stop -- box") {
			t.Errorf("host show did not retire stale SSH master: %q", b)
		}

		// Once fresh, host show keeps reusing the ControlMaster without -O stop.
		_ = os.Remove(sshLog)
		out2, _, err := runApart(t, "host", "show", "box")
		if err != nil {
			t.Fatalf("second host show: %v", err)
		}
		if !strings.Contains(out2, "Level now: microvm.") {
			t.Errorf("second host show output:\n%s", out2)
		}
		if b, _ := os.ReadFile(sshLog); strings.Contains(string(b), "-O stop") {
			t.Errorf("fresh host show unexpectedly retired SSH master:\n%s", b)
		}
	})

	t.Run("host set floor=microvm retries on a fresh SSH session when KVM group is stale", func(t *testing.T) {
		_ = os.Remove(stoppedMarker)
		_ = os.Remove(sshLog)

		msg := okSaid(t, "host", "set", "box", "floor=microvm")
		if !strings.Contains(msg, "box: floor none → microvm.") {
			t.Errorf("host set floor=microvm = %q", msg)
		}
		saved, err := client.FindHost("box")
		if err != nil || saved.WallFloor != "microvm" {
			t.Fatalf("saved floor = %q, %v", saved.WallFloor, err)
		}
		if b, _ := os.ReadFile(sshLog); !strings.Contains(string(b), "-O stop -- box") {
			t.Errorf("host set did not retire stale SSH master: %q", b)
		}
	})
}
