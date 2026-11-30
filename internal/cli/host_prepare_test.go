package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestHostAddPrepareMicroVMAndNonKVM(t *testing.T) {
	t.Run("KVM host prints microvm walls ready with boot time and saves host.prepared", func(t *testing.T) {
		_, tr := withFake(t, nil)
		tr.Features = []string{"sandbox", api.FeaturePrepare}
		tr.Answers = map[string]any{
			"sandbox.probe": api.CapProbe{
				OS: "linux", Arch: "amd64", Kernel: "6.12.0",
				Systemd: 257, CgroupV2: true, Delegated: []string{"cpu", "memory", "pids"},
				User: "me", UserManager: true, Linger: true,
				KVM: api.KVM{Present: true, Usable: true}, CPUVirt: "vmx",
				MemTotal: 64 << 30, MemForSessions: 52 << 30,
				Runtimes: []string{"2026.11.0"},
				Walls: []api.WallProbe{
					{Driver: "chv", Level: api.LevelMicroVM, Version: "55.0", OK: true},
				},
			},
			"sandbox.prepare": api.PrepareResult{
				Level: api.LevelMicroVM, Driver: "chv", BootMS: 900,
				Runtime: "2026.11.0", Arch: "amd64", MemTotal: 64 << 30,
			},
		}

		ctx := context.Background()
		h := client.Host{Name: "kvmbox", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-kvm"}}
		out, err := said(t, func() error {
			return addHostWithOptions(ctx, quietPrompts(ctx), h, hostAddOpts{installYes: true, skipAgents: true})
		})
		if err != nil {
			t.Fatalf("addHostWithOptions: %v\n%s", err, out)
		}
		for _, want := range []string{
			"Sandboxes on kvmbox:",
			"microvm walls ready: a test sandbox booted in 900ms and was deleted",
			"Agents:",
			"✓ Claude Code      ",
			", fetched on first use",
			"kvmbox is ready. Floor: microvm, room for 13 sandboxes of 4 GiB. Start a session with `" + brand.Name + " run --host kvmbox claude`, or run `" + brand.Name + "`.",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("output lacks %q:\n%s", want, out)
			}
		}
		_, agentsOut, _ := strings.Cut(out, "\nAgents:\n")
		if strings.Contains(agentsOut, "not installed") || strings.Contains(out, "agents install") {
			t.Errorf("walled host add unexpectedly printed host-install warning:\n%s", out)
		}

		saved, err := client.FindHost("kvmbox")
		if err != nil {
			t.Fatalf("FindHost: %v", err)
		}
		if saved.WallFloor != api.LevelMicroVM {
			t.Errorf("WallFloor = %q, want microvm", saved.WallFloor)
		}
		if saved.Prepared == nil || saved.Prepared.Level != api.LevelMicroVM || saved.Prepared.Runtime != "2026.11.0" || saved.Prepared.Arch != "amd64" || saved.Prepared.MemTotal != 64<<30 || saved.Prepared.PreparedAt.IsZero() {
			t.Fatalf("saved.Prepared = %+v", saved.Prepared)
		}
		// hosts.toml with [host.prepared] passes `config check`.
		chkOut, _, code := runConfigCheckMain(t, "config", "check", "--json")
		if code != 0 {
			t.Fatalf("config check failed on saved host.prepared (code %d):\n%s", code, chkOut)
		}
	})

	t.Run("non-KVM host saves and names current level", func(t *testing.T) {
		_, tr := withFake(t, nil)
		tr.Features = []string{"sandbox", api.FeaturePrepare}
		tr.Answers = map[string]any{
			"sandbox.probe": api.CapProbe{
				OS: "linux", Arch: "amd64", Kernel: "6.12.0",
				User: "me", UserManager: true, Linger: true,
				KVM: api.KVM{Present: false}, Virt: "kvm",
				Bwrap: true, BwrapVersion: "0.11.0", LandlockABI: 6, Seccomp: true, UserNS: true,
				MemTotal: 16 << 30, MemForSessions: 12 << 30,
				Walls: []api.WallProbe{
					{Driver: "process", Level: api.LevelProcess, Version: "0.11.0", OK: true},
				},
			},
			"sandbox.prepare": api.PrepareResult{
				Level: api.LevelProcess, Driver: "process", BootMS: 120,
				Arch: "amd64", MemTotal: 16 << 30,
			},
		}

		ctx := context.Background()
		h := client.Host{Name: "vps", Machine: &client.Machine{Provider: "fake", ID: "fake-vps"}}
		out, err := said(t, func() error {
			return addHostWithOptions(ctx, quietPrompts(ctx), h, hostAddOpts{installYes: true, skipAgents: true})
		})
		if err != nil {
			t.Fatalf("addHostWithOptions: %v\n%s", err, out)
		}
		if !strings.Contains(out, "process walls ready: a test sandbox booted in 120ms and was deleted") {
			t.Errorf("output lacks process ready line:\n%s", out)
		}
		saved, err := client.FindHost("vps")
		if err != nil || saved.WallFloor != api.LevelProcess || saved.Prepared == nil || saved.Prepared.Level != api.LevelProcess {
			t.Fatalf("saved = %+v, err=%v", saved, err)
		}
	})

	t.Run("interactive host add on walled host skips host-install checklist and reports cached pinned agents", func(t *testing.T) {
		_, tr := withFake(t, nil)
		tr.Features = []string{"sandbox", api.FeaturePrepare}
		tr.Answers = map[string]any{
			"sandbox.probe": api.CapProbe{
				OS: "linux", Arch: "amd64", Kernel: "6.12.0",
				User: "me", UserManager: true, Linger: true,
				MemTotal: 8 << 30, MemForSessions: 6 << 30,
				Walls: []api.WallProbe{
					{Driver: "gvisor", Level: api.LevelGVisor, Version: "release-20261123.1", OK: true},
				},
			},
			"sandbox.prepare": api.PrepareResult{
				Level: api.LevelGVisor, Driver: "gvisor", BootMS: 250,
				Arch: "amd64", MemTotal: 8 << 30,
			},
			"agents.check": []api.AgentCheck{
				{Kind: "claude", Title: "Claude Code", Installed: false, PinnedVersion: "2.1.326", PinnedCached: true},
				{Kind: "codex", Title: "Codex", Installed: false, PinnedVersion: "0.172.0", PinnedCached: false},
			},
		}

		ctx := context.Background()
		var promptOut bytes.Buffer
		p := testPrompts("", &promptOut) // interactive terminal, empty stdin (would fail if checklist asked)
		h := client.Host{Name: "hb", Machine: &client.Machine{Provider: "fake", ID: "fake-hb"}}
		out, err := said(t, func() error {
			return addHostWithOptions(ctx, p, h, hostAddOpts{installYes: true, skipAgents: false})
		})
		if err != nil {
			t.Fatalf("interactive walled host add: %v\n%s", err, out)
		}
		for _, want := range []string{
			"✓ Claude Code        2.1.326, cached",
			"✓ Codex              0.172.0, fetched on first use",
			"hb is ready. Floor: gvisor",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("output lacks %q:\n%s", want, out)
			}
		}
		_, agentsOut, _ := strings.Cut(out, "\nAgents:\n")
		if strings.Contains(agentsOut, "not installed") {
			t.Errorf("interactive walled host add unexpectedly printed not installed in Agents:\n%s", agentsOut)
		}
		for _, bad := range []string{"agents install", "Type the numbers"} {
			if strings.Contains(out, bad) || strings.Contains(promptOut.String(), bad) {
				t.Errorf("interactive walled host add unexpectedly contained %q:\n%s\n%s", bad, out, promptOut.String())
			}
		}
	})
}

func TestHostAddPrepareNoSandboxAndValidation(t *testing.T) {
	_, tr := withFake(t, nil)
	tr.Features = []string{"sandbox", api.FeaturePrepare}

	ctx := context.Background()
	h := client.Host{Name: "plainbox", Machine: &client.Machine{Provider: "fake", ID: "fake-plain"}}
	out, err := said(t, func() error {
		return addHostWithOptions(ctx, quietPrompts(ctx), h, hostAddOpts{noSandbox: true, installYes: true, skipAgents: true})
	})
	if err != nil {
		t.Fatalf("addHost --no-sandbox: %v\n%s", err, out)
	}
	if strings.Contains(out, "Sandboxes on") {
		t.Errorf("--no-sandbox printed Sandboxes block:\n%s", out)
	}
	for _, op := range tr.Requests() {
		if op == "sandbox.probe" || op == "sandbox.prepare" || strings.HasPrefix(op, "runtime.") {
			t.Errorf("--no-sandbox unexpectedly sent %q", op)
		}
	}
	if saved, err := client.FindHost("plainbox"); err != nil || saved.WallFloor != "" || saved.Prepared != nil {
		t.Fatalf("--no-sandbox saved = %+v (err=%v), want empty floor and nil Prepared", saved, err)
	}

	// Flag validation.
	if got, code := lineErr(t, "host", "add", "mybox", "--root-step", "bogus"); code != 2 || !strings.Contains(got, "run, print or skip") {
		t.Errorf("bad --root-step: exit %d\n%s", code, got)
	}
	if got, code := lineErr(t, "host", "add", "mybox", "--no-sandbox", "--floor", "process"); code != 2 || !strings.Contains(got, "--no-sandbox cannot be combined") {
		t.Errorf("--no-sandbox --floor: exit %d\n%s", code, got)
	}
	if got, code := lineErr(t, "host", "add", "mybox", "--no-sandbox", "--root-step", "print"); code != 2 || !strings.Contains(got, "--no-sandbox cannot be combined") {
		t.Errorf("--no-sandbox --root-step: exit %d\n%s", code, got)
	}
	if got, code := lineErr(t, "host", "add", "mybox", "--nitro-slots", "0"); code != 2 || !strings.Contains(got, "whole number above 0") {
		t.Errorf("--nitro-slots 0: exit %d\n%s", code, got)
	}
	if got, code := lineErr(t, "host", "add", "mybox", "--nitro-slots", "-4"); code != 2 || !strings.Contains(got, "whole number above 0") {
		t.Errorf("--nitro-slots -4: exit %d\n%s", code, got)
	}
	if got, code := lineErr(t, "host", "add", "mybox", "--no-sandbox", "--nitro-slots", "16"); code != 2 || !strings.Contains(got, "--no-sandbox cannot be combined") {
		t.Errorf("--no-sandbox --nitro-slots: exit %d\n%s", code, got)
	}
	if got, code := lineErr(t, "host", "add", "--local", "--nitro-slots", "16"); code != 2 || !strings.Contains(got, "--local cannot be combined") {
		t.Errorf("--local --nitro-slots: exit %d\n%s", code, got)
	}
	if got, code := lineErr(t, "host", "add", "mybox", "--account-script", "print", "--nitro-slots", "16"); code != 2 || !strings.Contains(got, "--account-script cannot be combined with --nitro-slots") {
		t.Errorf("--account-script --nitro-slots: exit %d\n%s", code, got)
	}

	t.Run("EC2 Nitro host add --nitro-slots --root-step print writes nitro root script", func(t *testing.T) {
		tmp := t.TempDir()
		t.Chdir(tmp)
		_, tr := withFake(t, nil)
		tr.Features = []string{"sandbox", api.FeaturePrepare}
		tr.Answers = map[string]any{
			"sandbox.probe": api.CapProbe{
				OS: "linux", Arch: "arm64", Kernel: "6.18.51-120.162.amzn2023.aarch64",
				Distro: "Amazon Linux 2023", User: "ec2-user", UserManager: true, Linger: true,
				HasSetfacl: true, Sudo: true, Bwrap: true, BwrapVersion: "0.11.0",
				LandlockABI: 5, Seccomp: true, UserNS: true,
				Nitro: &api.Nitro{
					Present: true, Usable: false,
					Pools: map[string]int64{"vcpus": 8, "vcpu_budget": 40, "pcie_slots": 8},
				},
				Walls: []api.WallProbe{
					{Driver: "nitro", Level: api.LevelMicroVM, OK: false, Facts: map[string]string{"nitro_present": "true", "nitro_usable": "false"}},
					{Driver: "process", Level: api.LevelProcess, OK: true},
				},
			},
			"sandbox.prepare": api.PrepareResult{Level: api.LevelProcess, Driver: "process", BootMS: 95, Arch: "arm64"},
		}
		ctx := context.Background()
		h := client.Host{Name: "ec2", Machine: &client.Machine{Provider: "fake", ID: "fake-ec2"}}
		out, err := said(t, func() error {
			return addHostWithOptions(ctx, quietPrompts(ctx), h, hostAddOpts{
				rootStepMode: "print", nitroSlots: 24, installYes: true, skipAgents: true,
			})
		})
		if err != nil {
			t.Fatalf("addHostWithOptions(nitro): %v\n%s", err, out)
		}
		scriptBytes, err := os.ReadFile(filepath.Join(tmp, brand.Name+"-root-ec2.sh"))
		if err != nil {
			t.Fatalf("read printed nitro root script: %v", err)
		}
		sc := string(scriptBytes)
		for _, want := range []string{"nitro-acl", "nitro-udev", "nitro-slots", "pcie_slots", "24", "128 MiB"} {
			if !strings.Contains(sc, want) {
				t.Errorf("printed nitro root script missing %q:\n%s", want, sc)
			}
		}
	})
}

func TestHostAddPrepareFailedBootPinsNoFloor(t *testing.T) {
	_, tr := withFake(t, nil)
	tr.Features = []string{"sandbox", api.FeaturePrepare}
	tr.Answers = map[string]any{
		"sandbox.probe": api.CapProbe{
			OS: "linux", Arch: "amd64", Kernel: "6.12.0",
			KVM: api.KVM{Present: true, Usable: true},
			Walls: []api.WallProbe{
				{Driver: "chv", Level: api.LevelMicroVM, Version: "55.0", OK: true},
			},
		},
	}
	tr.Fail("sandbox.prepare", &proto.Error{
		Code:    api.CodeSandboxBoot,
		Message: "guest init did not answer within 60s",
		Hint:    "Run `" + brand.Name + " host doctor broken`.",
	})

	ctx := context.Background()
	h := client.Host{Name: "broken", Machine: &client.Machine{Provider: "fake", ID: "fake-broken"}}
	out, err := said(t, func() error {
		return addHostWithOptions(ctx, quietPrompts(ctx), h, hostAddOpts{installYes: true, skipAgents: true})
	})
	if err != nil {
		t.Fatalf("failed test boot should still save host without fatal error, got: %v\n%s", err, out)
	}
	if !strings.Contains(out, "microvm test sandbox failed: guest init did not answer within 60s") {
		t.Errorf("output lacks boot failure message:\n%s", out)
	}
	if !strings.Contains(out, "broken is saved without a wall floor yet.") {
		t.Errorf("output lacks saved-without-floor summary:\n%s", out)
	}
	saved, err := client.FindHost("broken")
	if err != nil {
		t.Fatalf("host was not saved after failed test boot: %v", err)
	}
	if saved.WallFloor != "" {
		t.Errorf("failed test boot pinned WallFloor = %q, want empty", saved.WallFloor)
	}
	if saved.Prepared != nil {
		t.Errorf("failed test boot wrote Prepared = %+v, want nil", saved.Prepared)
	}
}

func TestHostAddPrepareRootStepPrintAndRun(t *testing.T) {
	kvmLockedProbe := api.CapProbe{
		OS: "linux", Arch: "amd64", Kernel: "6.12.0",
		User: "me", UserManager: true, Linger: true, HasSetfacl: true,
		Sudo: true, SudoPasswordless: true,
		KVM:   api.KVM{Present: true, Usable: false, Mode: "crw-rw----", Group: "kvm"},
		Bwrap: true, BwrapVersion: "0.11.0", LandlockABI: 6, Seccomp: true, UserNS: true,
		Walls: []api.WallProbe{
			{Driver: "chv", Level: api.LevelMicroVM, OK: false, Facts: map[string]string{"kvm": "present", "kvm_usable": "false"}},
			{Driver: "process", Level: api.LevelProcess, Version: "0.11.0", OK: true},
		},
	}
	kvmReadyProbe := kvmLockedProbe
	kvmReadyProbe.KVM.Usable = true
	kvmReadyProbe.KVM.InGroup = true
	kvmReadyProbe.Walls = []api.WallProbe{
		{Driver: "chv", Level: api.LevelMicroVM, Version: "55.0", OK: true},
		{Driver: "process", Level: api.LevelProcess, Version: "0.11.0", OK: true},
	}

	t.Run("--root-step print writes 0600 script and keeps process level", func(t *testing.T) {
		tmp := t.TempDir()
		t.Chdir(tmp)
		_, tr := withFake(t, nil)
		tr.Features = []string{"sandbox", api.FeaturePrepare}
		tr.Answers = map[string]any{
			"sandbox.probe": kvmLockedProbe,
			"sandbox.prepare": api.PrepareResult{
				Level: api.LevelProcess, Driver: "process", BootMS: 110, Arch: "amd64",
			},
		}

		ctx := context.Background()
		h := client.Host{Name: "lab", Machine: &client.Machine{Provider: "fake", ID: "fake-lab"}}
		out, err := said(t, func() error {
			return addHostWithOptions(ctx, quietPrompts(ctx), h, hostAddOpts{rootStepMode: "print", installYes: true, skipAgents: true})
		})
		if err != nil {
			t.Fatalf("addHost --root-step print: %v\n%s", err, out)
		}
		scriptPath := filepath.Join(tmp, brand.Name+"-root-lab.sh")
		fi, err := os.Stat(scriptPath)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("root script stat = %v (err=%v), want 0600", fi, err)
		}
		if !strings.Contains(out, "sudo sh ") || !strings.Contains(out, "process walls ready:") {
			t.Errorf("output:\n%s", out)
		}
	})

	t.Run("--root-step run on trusted host upgrades to microvm and records undo", func(t *testing.T) {
		_, tr := withFake(t, nil)
		tr.Features = []string{"sandbox", api.FeaturePrepare}
		applied := false
		tr.OnRun = func(remote string) {
			if strings.Contains(remote, "/usr/bin/sudo -n /bin/sh -c") && strings.Contains(remote, "usermod -aG kvm me") {
				applied = true
			}
		}
		tr.Answers = map[string]any{
			"sandbox.probe": kvmLockedProbe,
			"sandbox.prepare": api.PrepareResult{
				Level: api.LevelMicroVM, Driver: "chv", BootMS: 850, Runtime: "2026.11.0", Arch: "amd64",
			},
		}
		tr.OnRequest = func(op string) {
			if op == "sandbox.probe" && applied {
				tr.Answers["sandbox.probe"] = kvmReadyProbe
			}
		}

		ctx := context.Background()
		h := client.Host{Name: "desk", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-desk"}}
		out, err := said(t, func() error {
			return addHostWithOptions(ctx, quietPrompts(ctx), h, hostAddOpts{rootStepMode: "run", installYes: true, skipAgents: true})
		})
		if err != nil {
			t.Fatalf("addHost --root-step run: %v\n%s", err, out)
		}
		if !applied {
			t.Fatal("root step script was not executed over transport")
		}
		if !strings.Contains(out, "microvm walls ready: a test sandbox booted in 850ms and was deleted") {
			t.Errorf("output lacks microvm ready line:\n%s", out)
		}
		saved, err := client.FindHost("desk")
		if err != nil || saved.WallFloor != api.LevelMicroVM || saved.Prepared == nil || saved.Prepared.Level != api.LevelMicroVM {
			t.Fatalf("saved = %+v (err=%v)", saved, err)
		}
		rec, ok, err := client.LoadRootSteps("desk")
		if err != nil || !ok || len(rec.Steps) != 2 {
			t.Fatalf("root-steps.json = %+v, ok=%v, err=%v", rec, ok, err)
		}
	})

	t.Run("--root-step run on untrusted host refuses with exit code 5 when input is off", func(t *testing.T) {
		_, tr := withFake(t, nil)
		tr.Features = []string{"sandbox", api.FeaturePrepare}
		tr.Answers = map[string]any{"sandbox.probe": kvmLockedProbe}
		ranSudo := false
		tr.OnRun = func(remote string) {
			if strings.Contains(remote, "/usr/bin/sudo") {
				ranSudo = true
			}
		}

		ctx := context.Background()
		h := client.Host{Name: "peer", Trusted: false, Machine: &client.Machine{Provider: "fake", ID: "fake-peer"}}
		_, err := said(t, func() error {
			return addHostWithOptions(ctx, quietPrompts(ctx), h, hostAddOpts{rootStepMode: "run", installYes: true, skipAgents: true})
		})
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Kind != client.KindRefused || ue.Code != "root_step_refused" {
			t.Fatalf("err = %v, want KindRefused root_step_refused", err)
		}
		if ranSudo {
			t.Fatal("sudo must never run on untrusted host with input off")
		}
	})

	t.Run("--root-step run --yes fails when sudo needs password", func(t *testing.T) {
		_, tr := withFake(t, nil)
		tr.Features = []string{"sandbox", api.FeaturePrepare}
		p := kvmLockedProbe
		p.SudoPasswordless = false
		tr.Answers = map[string]any{"sandbox.probe": p}

		ctx := context.Background()
		h := client.Host{Name: "pwbox", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-pw"}}
		_, err := said(t, func() error {
			return addHostWithOptions(ctx, quietPrompts(ctx), h, hostAddOpts{rootStepMode: "run", installYes: true, skipAgents: true})
		})
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Code != "sudo_password_required" {
			t.Fatalf("err = %v, want sudo_password_required", err)
		}
	})

	t.Run("long root step does not expire post-root probe or AgentChecks context", func(t *testing.T) {
		oldInit := hostAddInitTimeout
		hostAddInitTimeout = 150 * time.Millisecond
		t.Cleanup(func() { hostAddInitTimeout = oldInit })

		_, tr := withFake(t, nil)
		tr.Features = []string{"sandbox", api.FeaturePrepare}
		applied := false
		tr.OnRun = func(remote string) {
			if strings.Contains(remote, "/usr/bin/sudo -n /bin/sh -c") {
				time.Sleep(200 * time.Millisecond) // outlives hostAddInitTimeout
				applied = true
			}
		}
		tr.Answers = map[string]any{
			"sandbox.probe": kvmLockedProbe,
			"sandbox.prepare": api.PrepareResult{
				Level: api.LevelMicroVM, Driver: "chv", BootMS: 400, Runtime: "2026.11.0", Arch: "amd64",
			},
			"agents.check": []api.AgentCheck{
				{Kind: "claude", Title: "Claude Code", Installed: true, Login: api.LoginYes},
			},
		}
		tr.OnRequest = func(op string) {
			if op == "sandbox.probe" && applied {
				tr.Answers["sandbox.probe"] = kvmReadyProbe
			}
		}

		ctx := context.Background()
		h := client.Host{Name: "slowbox", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-slow"}}
		var gotChecks []api.AgentCheck
		out, err := said(t, func() error {
			var cerr error
			gotChecks, _, cerr = connectHostWithOptions(ctx, os.Stderr, quietPrompts(ctx), &h, client.PinOptions{AcceptFirstUse: true}, hostAddOpts{rootStepMode: "run", installYes: true, skipAgents: true}, func(string) (bool, error) { return true, nil }, nil)
			return cerr
		})
		if err != nil {
			t.Fatalf("connectHostWithOptions: %v\n%s", err, out)
		}
		saved, err := client.FindHost("slowbox")
		if err != nil || saved.WallFloor != api.LevelMicroVM {
			t.Fatalf("post-root re-probe failed to upgrade floor: saved=%+v err=%v", saved, err)
		}
		if len(gotChecks) != 1 || gotChecks[0].Kind != "claude" {
			t.Fatalf("post-prepare AgentChecks lost on expired initial context: got %+v", gotChecks)
		}
	})
}

func TestConfigCheckHostPreparedValidation(t *testing.T) {
	hosttest.New(t)
	badHosts := `[[host]]
name = "box"
ssh = "box"

[host.prepared]
level = "bogus"
level_after_root = "wrong"
mem_total = -1
`
	writeConfigFiles(t, "", badHosts)
	out, _, code := runConfigCheckMain(t, "config", "check", "--json")
	if code != 1 {
		t.Fatalf("invalid host.prepared code = %d, want 1\n%s", code, out)
	}
	var rep configReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	var gotMsgs []string
	for _, f := range rep.Findings {
		gotMsgs = append(gotMsgs, f.Message)
	}
	joined := strings.Join(gotMsgs, "\n")
	for _, want := range []string{"prepared.level", "prepared.level_after_root", "prepared.mem_total"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q finding in:\n%s", want, joined)
		}
	}
}

func TestHostAddRootStepFlagCompletion(t *testing.T) {
	completionFixture(t)
	out, errOut, err := runApart(t, cobra.ShellCompRequestCmd, "host", "add", "--root-step", "")
	if err != nil {
		t.Fatalf("__complete host add --root-step: %v\nstderr: %s", err, errOut)
	}
	for _, want := range []string{"run\t", "print\t", "skip\t", ":4\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("__complete host add --root-step missing %q in:\n%s", want, out)
		}
	}
}

func TestHostAddReadySummaryNamesRunHost(t *testing.T) {
	cases := []struct {
		name string
		host string
		out  prepareOutcome
		want string
	}{
		{
			name: "with floor and room",
			host: "kvmbox",
			out:  prepareOutcome{attempted: true, floor: api.LevelMicroVM, memForSessions: 12 << 30},
			want: "Start a session with `" + brand.Name + " run --host kvmbox claude`, or run `" + brand.Name + "`.",
		},
		{
			name: "with floor and no room",
			host: "hb",
			out:  prepareOutcome{attempted: true, floor: api.LevelGVisor},
			want: "Start a session with `" + brand.Name + " run --host hb claude`, or run `" + brand.Name + "`.",
		},
		{
			name: "without floor quotes host name",
			host: "my box",
			out:  prepareOutcome{},
			want: "Start a session with `" + brand.Name + " run --host 'my box' claude`, or run `" + brand.Name + "`.",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var b bytes.Buffer
			printHostAddReadySummary(&b, client.Host{Name: tc.host}, tc.out)
			got := b.String()
			if !strings.Contains(got, tc.want) {
				t.Errorf("ready summary = %q, want substring %q", got, tc.want)
			}
			if strings.Contains(got, "new "+tc.host+" --agent") {
				t.Errorf("ready summary still mentions old new --agent form: %q", got)
			}
		})
	}
}

func TestHostPrepareCommandSeparateAccountsPrint(t *testing.T) {
	launchSHA := strings.Repeat("c", 64)
	stagedPath := "/home/me/.local/share/" + brand.Name + "/artefacts/sha256/" + launchSHA
	artefactDir := "/home/me/.local/share/" + brand.Name + "/artefacts/sha256"

	t.Run("stages launcher via runtime manifest and prints hardened root script", func(t *testing.T) {
		tmp := t.TempDir()
		t.Chdir(tmp)
		_, tr := withFake(t, nil)
		oldManifest := runtimeManifestFunc
		runtimeManifestFunc = func() api.RuntimeManifest {
			return api.RuntimeManifest{
				Release: "0.9.0",
				Runtime: "2026.11.0",
				Items: []api.RuntimeAsset{
					{
						Kind:   "launch",
						Name:   brand.LaunchBinary,
						Arch:   "arm64",
						SHA256: launchSHA,
						Size:   4096,
						URL:    "https://example.invalid/" + brand.LaunchBinary + "-linux-arm64",
					},
				},
			}
		}
		t.Cleanup(func() { runtimeManifestFunc = oldManifest })

		releaseReachable := true
		tr.Features = []string{"sandbox", "runtime", api.FeaturePrepare}
		tr.Answers = map[string]any{
			"sandbox.probe": api.CapProbe{
				OS: "linux", Arch: "arm64", Kernel: "6.12.0",
				User: "me", UserManager: true, Linger: true,
				KVM: api.KVM{Present: true, Usable: true}, Sudo: true,
				ReleaseReachable: &releaseReachable,
				MemTotal:         16 << 30, MemForSessions: 12 << 30,
				Walls: []api.WallProbe{
					{Driver: "chv", Level: api.LevelMicroVM, Version: "55.0", OK: true},
				},
			},
			"runtime.status": api.RuntimeStatusResult{
				Runtimes:    []string{"2026.11.0"},
				Files:       map[string]int64{},
				ArtefactDir: artefactDir,
			},
			"runtime.fetch": api.RuntimeInstallResult{
				Runtime: "2026.11.0",
				Installed: []api.RuntimeInstalledFile{
					{Kind: "launch", Name: brand.LaunchBinary, SHA256: launchSHA, Size: 4096, Path: stagedPath},
				},
			},
			"sandbox.prepare": api.PrepareResult{
				Level: api.LevelMicroVM, Driver: "chv", BootMS: 420, Arch: "arm64", MemTotal: 16 << 30,
			},
		}

		h := client.Host{Name: "acctbox", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-acct"}}
		if err := client.SaveHost(context.Background(), h); err != nil {
			t.Fatal(err)
		}

		_, errOut, code := mainRun(t, "host", "prepare", "acctbox", "--separate-accounts", "--root-step", "print", "--yes")
		if code != 0 {
			t.Fatalf("host prepare --separate-accounts --root-step print exited %d:\n%s", code, errOut)
		}
		scriptPath := filepath.Join(tmp, brand.Name+"-root-acctbox.sh")
		raw, err := os.ReadFile(scriptPath)
		if err != nil {
			t.Fatalf("read printed root script: %v", err)
		}
		script := string(raw)
		for _, want := range []string{
			"1/2 slots",
			"2/2 launcher",
			"install -m 0600 -o root -g root '" + stagedPath + "'",
			"sha256sum -c",
			launchSHA,
			`/usr/local/libexec/` + brand.Name + `/launch ""`,
			`/etc/sudoers.d/` + brand.Name + `-me`,
			"visudo",
			"__ROOT_STEP_DONE__",
		} {
			if !strings.Contains(script, want) {
				t.Errorf("printed root script lacks %q:\n%s", want, script)
			}
		}
		_, undoRest, ok := strings.Cut(script, "# undo launcher\n")
		if !ok {
			t.Fatalf("printed script lacks # undo launcher section:\n%s", script)
		}
		sudoIdx := strings.Index(undoRest, "/etc/sudoers.d/"+brand.Name+"-me")
		keepIdx := strings.Index(undoRest, "_keep_launcher")
		binIdx := strings.Index(undoRest, "/usr/local/libexec/"+brand.Name+"/launch")
		undoSlotsIdx := strings.Index(undoRest, "# undo slots")
		if sudoIdx < 0 || keepIdx < 0 || binIdx < 0 || undoSlotsIdx < 0 || sudoIdx >= keepIdx || keepIdx >= binIdx || binIdx >= undoSlotsIdx {
			t.Errorf("undo in printed script must remove sudoers line, check other users, remove launcher binary, then undo slots:\n%s", undoRest)
		}
		saved, err := client.FindHost("acctbox")
		if err != nil || saved.WallFloor != api.LevelMicroVM || saved.Prepared == nil {
			t.Fatalf("saved host = %+v (err=%v)", saved, err)
		}
	})

	t.Run("reuses already-cached launcher path from runtime.status ArtefactDir", func(t *testing.T) {
		tmp := t.TempDir()
		t.Chdir(tmp)
		_, tr := withFake(t, nil)
		oldManifest := runtimeManifestFunc
		runtimeManifestFunc = func() api.RuntimeManifest {
			return api.RuntimeManifest{
				Release: "0.9.0",
				Runtime: "2026.11.0",
				Items: []api.RuntimeAsset{
					{
						Kind:   "launch",
						Name:   brand.LaunchBinary,
						Arch:   "arm64",
						SHA256: launchSHA,
						Size:   4096,
						URL:    "https://example.invalid/" + brand.LaunchBinary + "-linux-arm64",
					},
				},
			}
		}
		t.Cleanup(func() { runtimeManifestFunc = oldManifest })

		tr.Features = []string{"sandbox", "runtime", api.FeaturePrepare}
		tr.Answers = map[string]any{
			"sandbox.probe": api.CapProbe{
				OS: "linux", Arch: "arm64", Kernel: "6.12.0",
				User: "me", UserManager: true, Linger: true,
				KVM: api.KVM{Present: true, Usable: true}, Sudo: true,
				Walls: []api.WallProbe{
					{Driver: "chv", Level: api.LevelMicroVM, Version: "55.0", OK: true},
				},
			},
			"runtime.status": api.RuntimeStatusResult{
				Runtimes:    []string{"2026.11.0"},
				Files:       map[string]int64{launchSHA: 4096},
				ArtefactDir: artefactDir,
			},
			"sandbox.prepare": api.PrepareResult{
				Level: api.LevelMicroVM, Driver: "chv", BootMS: 420, Arch: "arm64",
			},
		}
		h := client.Host{Name: "cachedbox", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-cached"}}
		if err := client.SaveHost(context.Background(), h); err != nil {
			t.Fatal(err)
		}
		_, errOut, code := mainRun(t, "host", "prepare", "cachedbox", "--separate-accounts", "--root-step", "print", "--yes")
		if code != 0 {
			t.Fatalf("cachedbox prepare exited %d:\n%s", code, errOut)
		}
		raw, err := os.ReadFile(filepath.Join(tmp, brand.Name+"-root-cachedbox.sh"))
		if err != nil {
			t.Fatalf("read printed root script: %v", err)
		}
		if !strings.Contains(string(raw), stagedPath) || !strings.Contains(string(raw), launchSHA) {
			t.Fatalf("script missing cached staged path or sha256:\n%s", string(raw))
		}
	})

	t.Run("fails cleanly when manifest lacks signed launcher for arch", func(t *testing.T) {
		tmp := t.TempDir()
		t.Chdir(tmp)
		_, tr := withFake(t, nil)
		tr.Features = []string{"sandbox", "runtime", api.FeaturePrepare}
		tr.Answers = map[string]any{
			"sandbox.probe": api.CapProbe{
				OS: "linux", Arch: "amd64", Kernel: "6.12.0",
				User: "me", UserManager: true, Linger: true,
				KVM: api.KVM{Present: true, Usable: true}, Sudo: true,
				Walls: []api.WallProbe{
					{Driver: "chv", Level: api.LevelMicroVM, Version: "55.0", OK: true},
				},
			},
		}
		h := client.Host{Name: "nolaunch", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-nl"}}
		if err := client.SaveHost(context.Background(), h); err != nil {
			t.Fatal(err)
		}
		_, errOut, code := mainRun(t, "host", "prepare", "nolaunch", "--separate-accounts", "--root-step", "print", "--yes")
		if code == 0 {
			t.Fatal("host prepare --separate-accounts without launch manifest item succeeded, want failure")
		}
		if !strings.Contains(errOut, "no signed slot launcher binary") || !strings.Contains(errOut, "Try:") {
			t.Errorf("unexpected error output:\n%s", errOut)
		}
		if _, err := os.Stat(filepath.Join(tmp, brand.Name+"-root-nolaunch.sh")); !os.IsNotExist(err) {
			t.Errorf("script should not have been written when launcher is unavailable")
		}
	})

	// Verify completions on host prepare flags and invalid flag combinations.
	out, compErr, err := runApart(t, cobra.ShellCompRequestCmd, "host", "prepare", "--root-step", "")
	if err != nil {
		t.Fatalf("__complete host prepare --root-step: %v\nstderr: %s", err, compErr)
	}
	for _, want := range []string{"run\t", "print\t", "skip\t", ":4\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("__complete host prepare --root-step missing %q in:\n%s", want, out)
		}
	}
	if got, badCode := lineErr(t, "host", "add", "mybox", "--no-sandbox", "--separate-accounts"); badCode != 2 || !strings.Contains(got, "--no-sandbox cannot be combined") {
		t.Errorf("--no-sandbox --separate-accounts: exit %d\n%s", badCode, got)
	}
	if got, badCode := lineErr(t, "host", "add", "--local", "--separate-accounts"); badCode != 2 || !strings.Contains(got, "--separate-accounts") {
		t.Errorf("--local --separate-accounts: exit %d\n%s", badCode, got)
	}
	if got, badCode := lineErr(t, "host", "add", "mybox", "--account-script", "print", "--separate-accounts"); badCode != 2 || !strings.Contains(got, "--account-script") {
		t.Errorf("--account-script --separate-accounts: exit %d\n%s", badCode, got)
	}
}

func TestHostPrepareReprobesSavedFloorWithoutFloorFlag(t *testing.T) {
	t.Run("saved process floor upgrades to microvm when KVM is unlocked", func(t *testing.T) {
		_, tr := withFake(t, nil)
		tr.Features = []string{"sandbox", api.FeaturePrepare}
		kvmLocked := api.CapProbe{
			OS: "linux", Arch: "amd64", Kernel: "6.12.0",
			User: "me", UserManager: true, Linger: true, HasSetfacl: true,
			Sudo: true, SudoPasswordless: true,
			KVM:   api.KVM{Present: true, Usable: false, Mode: "crw-rw----", Group: "kvm"},
			Bwrap: true, BwrapVersion: "0.11.0", LandlockABI: 6, Seccomp: true, UserNS: true,
			Walls: []api.WallProbe{
				{Driver: "chv", Level: api.LevelMicroVM, OK: false, Facts: map[string]string{"kvm": "present", "kvm_usable": "false"}},
				{Driver: "process", Level: api.LevelProcess, Version: "0.11.0", OK: true},
			},
		}
		kvmReady := kvmLocked
		kvmReady.KVM.Usable = true
		kvmReady.KVM.InGroup = true
		kvmReady.Walls = []api.WallProbe{
			{Driver: "chv", Level: api.LevelMicroVM, Version: "55.0", OK: true},
			{Driver: "process", Level: api.LevelProcess, Version: "0.11.0", OK: true},
		}
		applied := false
		tr.OnRun = func(remote string) {
			if strings.Contains(remote, "/usr/bin/sudo -n /bin/sh -c") && strings.Contains(remote, "usermod -aG kvm me") {
				applied = true
			}
		}
		tr.Answers = map[string]any{
			"sandbox.probe": kvmLocked,
			"sandbox.prepare": api.PrepareResult{
				Level: api.LevelMicroVM, Driver: "chv", BootMS: 450, Arch: "amd64",
			},
		}
		tr.OnRequest = func(op string) {
			if op == "sandbox.probe" && applied {
				tr.Answers["sandbox.probe"] = kvmReady
			}
		}
		h := client.Host{
			Name:      "upbox",
			Trusted:   true,
			WallFloor: api.LevelProcess,
			Machine:   &client.Machine{Provider: "fake", ID: "fake-up"},
		}
		if err := client.SaveHost(context.Background(), h); err != nil {
			t.Fatal(err)
		}
		_, errOut, code := mainRun(t, "host", "prepare", "upbox", "--root-step", "run", "--yes")
		if code != 0 {
			t.Fatalf("host prepare upbox exited %d:\n%s", code, errOut)
		}
		saved, err := client.FindHost("upbox")
		if err != nil || saved.WallFloor != api.LevelMicroVM {
			t.Fatalf("saved WallFloor = %q (err=%v), want microvm", saved.WallFloor, err)
		}
	})

	t.Run("saved microvm floor re-probes to process when KVM is unavailable", func(t *testing.T) {
		_, tr := withFake(t, nil)
		tr.Features = []string{"sandbox", api.FeaturePrepare}
		tr.Answers = map[string]any{
			"sandbox.probe": api.CapProbe{
				OS: "linux", Arch: "amd64", Kernel: "6.12.0",
				User: "me", UserManager: true, Linger: true,
				KVM:   api.KVM{Present: false},
				Bwrap: true, BwrapVersion: "0.11.0", LandlockABI: 6, Seccomp: true, UserNS: true,
				Walls: []api.WallProbe{
					{Driver: "process", Level: api.LevelProcess, Version: "0.11.0", OK: true},
				},
			},
			"sandbox.prepare": api.PrepareResult{
				Level: api.LevelProcess, Driver: "process", BootMS: 90, Arch: "amd64",
			},
		}
		h := client.Host{
			Name:      "downbox",
			Trusted:   true,
			WallFloor: api.LevelMicroVM,
			Machine:   &client.Machine{Provider: "fake", ID: "fake-down"},
		}
		if err := client.SaveHost(context.Background(), h); err != nil {
			t.Fatal(err)
		}
		_, errOut, code := mainRun(t, "host", "prepare", "downbox", "--yes")
		if code != 0 {
			t.Fatalf("host prepare downbox exited %d:\n%s", code, errOut)
		}
		saved, err := client.FindHost("downbox")
		if err != nil || saved.WallFloor != api.LevelProcess {
			t.Fatalf("saved WallFloor = %q (err=%v), want process", saved.WallFloor, err)
		}
	})
}

func TestHostPrepareRootStepEdgeCases(t *testing.T) {
	t.Run("old helper without sandbox fails host prepare with wall_helper_old", func(t *testing.T) {
		_, tr := withFake(t, nil)
		tr.Features = []string{}
		h := client.Host{Name: "oldbox", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-old"}}
		if err := client.SaveHost(context.Background(), h); err != nil {
			t.Fatal(err)
		}
		_, errOut, code := mainRun(t, "host", "prepare", "oldbox", "--yes")
		if code == 0 {
			t.Fatal("host prepare on old helper succeeded, want failure")
		}
		if !strings.Contains(errOut, "too old for sandbox prepare") || !strings.Contains(errOut, brand.Name+" host upgrade oldbox") {
			t.Errorf("unexpected error output:\n%s", errOut)
		}
	})

	t.Run("no sudo reports no_sudo before sudo_password_required and preserves host prepare hint", func(t *testing.T) {
		launchSHA := strings.Repeat("d", 64)
		_, tr := withFake(t, nil)
		oldManifest := runtimeManifestFunc
		runtimeManifestFunc = func() api.RuntimeManifest {
			return api.RuntimeManifest{
				Release: "0.9.0",
				Runtime: "2026.11.0",
				Items: []api.RuntimeAsset{{
					Kind: "launch", Name: brand.LaunchBinary, Arch: "arm64",
					SHA256: launchSHA, Size: 1024, URL: "https://example.invalid/launch",
				}},
			}
		}
		t.Cleanup(func() { runtimeManifestFunc = oldManifest })
		tr.Features = []string{"sandbox", "runtime", api.FeaturePrepare}
		tr.Answers = map[string]any{
			"sandbox.probe": api.CapProbe{
				OS: "linux", Arch: "arm64", Kernel: "6.12.0",
				User: "me", UserManager: true, Linger: true,
				Sudo: false, SudoPasswordless: false,
				KVM: api.KVM{Present: true, Usable: true},
				Walls: []api.WallProbe{
					{Driver: "chv", Level: api.LevelMicroVM, Version: "55.0", OK: true},
				},
			},
			"runtime.status": api.RuntimeStatusResult{
				Runtimes:    []string{"2026.11.0"},
				Files:       map[string]int64{launchSHA: 1024},
				ArtefactDir: "/home/me/.local/share/" + brand.Name + "/artefacts/sha256",
			},
		}
		h := client.Host{Name: "nosudobox", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-nosudo"}}
		if err := client.SaveHost(context.Background(), h); err != nil {
			t.Fatal(err)
		}
		_, errOut, code := mainRun(t, "host", "prepare", "nosudobox", "--separate-accounts", "--root-step", "run", "--yes")
		if code == 0 {
			t.Fatal("host prepare --root-step run without sudo succeeded, want no_sudo failure")
		}
		if !strings.Contains(errOut, "has no sudo") {
			t.Errorf("expected no_sudo message (not password_required), got:\n%s", errOut)
		}
		wantHint := brand.Name + " host prepare nosudobox --separate-accounts --root-step print"
		if !strings.Contains(errOut, wantHint) {
			t.Errorf("error hint missing %q:\n%s", wantHint, errOut)
		}
	})

	t.Run("untrusted and shared hosts refuse --yes --root-step run even in interactive TTY", func(t *testing.T) {
		ctx := context.Background()
		var outBuf, promptOut bytes.Buffer
		pr := &prompter{ctx: ctx, in: strings.NewReader("sharedbox\n"), out: &promptOut, on: true}
		req := engine.AddHostRequest{CommandName: "host prepare", SeparateAccounts: true, RootStepMode: "run", InstallYes: true, Interactive: pr.on}
		obs := hostAddObserver(&outBuf, pr, nil, nil)
		plan := client.RootStepPlan{ScriptSHA256: strings.Repeat("e", 64)}

		untrusted := &client.Host{Name: "untrustedbox", Trusted: false}
		shown := false
		ok, err := engine.ConfirmUntrustedRootStep(ctx, untrusted, engine.RootStepPrintHint(untrusted.Name, req), req.Interactive, req.InstallYes, plan, &shown, obs)
		var ue *client.UserError
		if ok || !errors.As(err, &ue) || ue.Code != "root_step_refused" || exitCode(ue.Kind) != 5 {
			t.Fatalf("untrusted --yes = (%v, %v), want (false, root_step_refused exit 5)", ok, err)
		}
		if !strings.Contains(ue.Msg, "is untrusted") || !strings.Contains(ue.Hint, "--separate-accounts --root-step print") {
			t.Errorf("unexpected untrusted refusal: msg=%q hint=%q", ue.Msg, ue.Hint)
		}
		if promptOut.Len() != 0 {
			t.Errorf("untrusted --yes should not prompt interactively, wrote: %q", promptOut.String())
		}

		shared := &client.Host{Name: "sharedbox", Trusted: false, Labels: map[string]string{"tier": "shared"}}
		shown = false
		ok, err = engine.ConfirmUntrustedRootStep(ctx, shared, engine.RootStepPrintHint(shared.Name, req), req.Interactive, req.InstallYes, plan, &shown, obs)
		if ok || !errors.As(err, &ue) || ue.Code != "root_step_refused" || exitCode(ue.Kind) != 5 {
			t.Fatalf("shared --yes = (%v, %v), want (false, root_step_refused exit 5)", ok, err)
		}
		if !strings.Contains(ue.Msg, "is a shared host") {
			t.Errorf("shared host refusal should say 'is a shared host', got: %q", ue.Msg)
		}
	})

	t.Run("printAddRootStepPlan indents multi-line commands and undo lines", func(t *testing.T) {
		var buf bytes.Buffer
		plan := client.RootStepPlan{
			Steps: []client.RootStepItem{{
				ID:      "launcher",
				Command: "line1\nline2",
				Why:     "install launcher.",
				Undo:    "undo1\nundo2",
			}},
			ScriptSHA256: strings.Repeat("e", 64),
		}
		printAddRootStepPlan(&buf, "mybox", plan)
		got := buf.String()
		if !strings.Contains(got, "  1 launcher         line1\n                     line2\n") {
			t.Errorf("multi-line command not indented properly:\n%s", got)
		}
		if !strings.Contains(got, "                     Undo: undo1\n                           undo2\n") {
			t.Errorf("multi-line undo not indented properly:\n%s", got)
		}
	})
}

func TestSeparateAccountsOwnAccountLabels(t *testing.T) {
	p := api.CapProbe{
		OS: "linux", Arch: "amd64", Kernel: "6.12.0",
		User: "me", UserManager: true, Linger: true,
		KVM:              api.KVM{Present: true, Usable: true},
		SeparateAccounts: true,
		Walls: []api.WallProbe{
			{Driver: "chv", Level: api.LevelMicroVM, Version: "55.0", OK: true},
		},
	}
	var withOwn, hints bytes.Buffer
	printSandboxesBlock(&withOwn, &hints, "slotbox", p, "")
	if !strings.Contains(withOwn.String(), "Level now: microvm (own account).") {
		t.Errorf("printSandboxesBlock(SeparateAccounts=true) missing own account label:\n%s", withOwn.String())
	}

	p.SeparateAccounts = false
	var withoutOwn bytes.Buffer
	printSandboxesBlock(&withoutOwn, &hints, "plainbox", p, "")
	if strings.Contains(withoutOwn.String(), "own account") || !strings.Contains(withoutOwn.String(), "Level now: microvm.") {
		t.Errorf("printSandboxesBlock(SeparateAccounts=false) unexpected output:\n%s", withoutOwn.String())
	}

	if got := showSandbox(&api.WallInfo{Level: api.LevelMicroVM, OwnAccount: true}); got != "microvm (own account)" {
		t.Errorf("showSandbox(own account) = %q, want %q", got, "microvm (own account)")
	}
	if got := showSandbox(&api.WallInfo{Level: api.LevelMicroVM, OwnAccount: false}); got != "microvm" {
		t.Errorf("showSandbox(default) = %q, want %q", got, "microvm")
	}
	mapped := engine.MapWall(&api.WallInfo{Level: api.LevelMicroVM, Driver: "chv", OwnAccount: true, Slot: brand.Name + "-s03"})
	if mapped == nil || !mapped.OwnAccount || mapped.Slot != brand.Name+"-s03" {
		t.Errorf("engine.MapWall = %+v, want OwnAccount=true Slot=%s-s03", mapped, brand.Name)
	}
}
