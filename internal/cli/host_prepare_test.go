package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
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
			return addHostWithOptions(ctx, quietPrompts(), h, hostAddOpts{installYes: true, skipAgents: true})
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
			return addHostWithOptions(ctx, quietPrompts(), h, hostAddOpts{installYes: true, skipAgents: true})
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
		return addHostWithOptions(ctx, quietPrompts(), h, hostAddOpts{noSandbox: true, installYes: true, skipAgents: true})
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
			return addHostWithOptions(ctx, quietPrompts(), h, hostAddOpts{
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
		return addHostWithOptions(ctx, quietPrompts(), h, hostAddOpts{installYes: true, skipAgents: true})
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

	nestedProbe := api.CapProbe{
		OS: "linux", Arch: "arm64", Kernel: "7.0.0-38-generic",
		User: "user", UserManager: true, Linger: true,
		Sudo: true, SudoPasswordless: true,
		KVM:   api.KVM{Present: true, Usable: true},
		Bwrap: true, BwrapVersion: "0.11.0", LandlockABI: 6, Seccomp: true, UserNS: true, UserNSRestricted: true,
		Walls: []api.WallProbe{
			{Driver: "chv", Level: api.LevelMicroVM, Version: "55.0", OK: true},
			{
				Driver: "gvisor", Level: api.LevelGVisor, OK: false,
				Reason: "Ubuntu's AppArmor user-namespace restriction blocks runsc (kernel.apparmor_restrict_unprivileged_userns = 1)",
				Facts:  map[string]string{"apparmor_userns": "true", "runsc": "/home/user.linux/runsc", "runsc_apparmor": "blocked"},
			},
			{Driver: "process", Level: api.LevelProcess, Version: "0.11.0", OK: true},
		},
	}
	nestedGVisorReadyProbe := nestedProbe
	nestedGVisorReadyProbe.Walls = []api.WallProbe{
		{Driver: "chv", Level: api.LevelMicroVM, Version: "55.0", OK: true},
		{Driver: "gvisor", Level: api.LevelGVisor, Version: "release-20261123.1", OK: true, Facts: map[string]string{"runsc_apparmor": "allowed"}},
		{Driver: "process", Level: api.LevelProcess, Version: "0.11.0", OK: true},
	}

	t.Run("microvm failure falls back to process and prints runsc-apparmor unlocking gvisor", func(t *testing.T) {
		tmp := t.TempDir()
		t.Chdir(tmp)
		_, tr := withFake(t, nil)
		tr.Features = []string{"sandbox", api.FeaturePrepare}
		tr.Answers = map[string]any{"sandbox.probe": nestedProbe}
		var tried []string
		prevBoot := prepareSandboxBoot
		prepareSandboxBoot = func(_ context.Context, _ *client.Conn, a api.PrepareArgs) (api.PrepareResult, error) {
			tried = append(tried, a.Level)
			if a.Level == api.LevelMicroVM {
				return api.PrepareResult{}, &proto.Error{Code: api.CodeSandboxBoot, Message: "the VMM exited (exit code 1: jail-exec failed)"}
			}
			return api.PrepareResult{Level: a.Level, Driver: "process", BootMS: 120, Arch: "arm64"}, nil
		}
		t.Cleanup(func() { prepareSandboxBoot = prevBoot })

		h := client.Host{Name: "vm1", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-vm1"}}
		out, err := said(t, func() error {
			return addHostWithOptions(context.Background(), quietPrompts(), h, hostAddOpts{installYes: true, skipAgents: true})
		})
		if err != nil {
			t.Fatalf("addHostWithOptions(fallback process): %v\n%s", err, out)
		}
		if strings.Join(tried, ",") != "microvm,process" {
			t.Fatalf("boot levels tried = %v, want [microvm process]", tried)
		}
		saved, err := client.FindHost("vm1")
		if err != nil {
			t.Fatal(err)
		}
		if saved.WallFloor != api.LevelProcess {
			t.Fatalf("WallFloor = %q, want process", saved.WallFloor)
		}
		if saved.Prepared == nil || saved.Prepared.Level != api.LevelProcess || saved.Prepared.LevelAfterRoot != api.LevelGVisor {
			t.Fatalf("Prepared = %+v, want Level=process LevelAfterRoot=gvisor", saved.Prepared)
		}
		sc, err := os.ReadFile(filepath.Join(tmp, brand.Name+"-root-vm1.sh"))
		if err != nil {
			t.Fatalf("expected printed runsc-apparmor root script: %v\n%s", err, out)
		}
		if !strings.Contains(string(sc), "runsc-apparmor") {
			t.Fatalf("printed root script missing runsc-apparmor:\n%s", string(sc))
		}
		if !strings.Contains(out, "Floor: process") {
			t.Errorf("summary missing Floor: process:\n%s", out)
		}
	})

	t.Run("--root-step run includes runsc-apparmor when microvm probed OK and falls back to gvisor", func(t *testing.T) {
		_, tr := withFake(t, nil)
		tr.Features = []string{"sandbox", api.FeaturePrepare}
		tr.Answers = map[string]any{"sandbox.probe": nestedProbe}
		ranRunscStep := false
		tr.OnRun = func(remote string) {
			if strings.Contains(remote, "runsc-apparmor") {
				ranRunscStep = true
			}
		}
		tr.OnRequest = func(op string) {
			if op == "sandbox.probe" && ranRunscStep {
				tr.SetAnswer("sandbox.probe", nestedGVisorReadyProbe)
			}
		}
		var tried []string
		prevBoot := prepareSandboxBoot
		prepareSandboxBoot = func(_ context.Context, _ *client.Conn, a api.PrepareArgs) (api.PrepareResult, error) {
			tried = append(tried, a.Level)
			if a.Level == api.LevelMicroVM {
				return api.PrepareResult{}, &proto.Error{Code: api.CodeSandboxBoot, Message: "the VMM exited"}
			}
			return api.PrepareResult{Level: a.Level, Driver: "gvisor", BootMS: 220, Arch: "arm64"}, nil
		}
		t.Cleanup(func() { prepareSandboxBoot = prevBoot })

		h := client.Host{Name: "vm2", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-vm2"}}
		out, err := said(t, func() error {
			return addHostWithOptions(context.Background(), quietPrompts(), h, hostAddOpts{rootStepMode: "run", installYes: true, skipAgents: true})
		})
		if err != nil {
			t.Fatalf("addHostWithOptions(runsc root step): %v\n%s", err, out)
		}
		if !ranRunscStep {
			t.Fatalf("expected --root-step run to apply runsc-apparmor:\n%s", out)
		}
		if strings.Join(tried, ",") != "microvm,gvisor" {
			t.Fatalf("boot levels tried = %v, want [microvm gvisor]", tried)
		}
		saved, err := client.FindHost("vm2")
		if err != nil {
			t.Fatal(err)
		}
		if saved.WallFloor != api.LevelGVisor || saved.Prepared == nil || saved.Prepared.Level != api.LevelGVisor {
			t.Fatalf("saved = %+v, want WallFloor=gvisor and Prepared.Level=gvisor", saved)
		}
	})

	t.Run("explicit --floor microvm never silently downgrades on failed test boot", func(t *testing.T) {
		_, tr := withFake(t, nil)
		tr.Features = []string{"sandbox", api.FeaturePrepare}
		tr.Answers = map[string]any{"sandbox.probe": nestedGVisorReadyProbe}
		var tried []string
		prevBoot := prepareSandboxBoot
		prepareSandboxBoot = func(_ context.Context, _ *client.Conn, a api.PrepareArgs) (api.PrepareResult, error) {
			tried = append(tried, a.Level)
			return api.PrepareResult{}, &proto.Error{Code: api.CodeSandboxBoot, Message: "the VMM exited"}
		}
		t.Cleanup(func() { prepareSandboxBoot = prevBoot })

		h := client.Host{Name: "pinned", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-pinned"}}
		out, err := said(t, func() error {
			return addHostWithOptions(context.Background(), quietPrompts(), h, hostAddOpts{requestedFloor: api.LevelMicroVM, installYes: true, skipAgents: true})
		})
		if err != nil {
			t.Fatalf("addHostWithOptions(explicit floor): %v\n%s", err, out)
		}
		if strings.Join(tried, ",") != "microvm" {
			t.Fatalf("explicit --floor microvm tried %v, must not fall back", tried)
		}
		saved, err := client.FindHost("pinned")
		if err != nil {
			t.Fatal(err)
		}
		if saved.WallFloor != "" || saved.Prepared != nil {
			t.Fatalf("explicit --floor microvm failure pinned %q / %+v, want empty floor", saved.WallFloor, saved.Prepared)
		}
	})

	t.Run("fallback never downgrades to none when all walled levels fail", func(t *testing.T) {
		_, tr := withFake(t, nil)
		tr.Features = []string{"sandbox", api.FeaturePrepare}
		tr.Answers = map[string]any{"sandbox.probe": nestedGVisorReadyProbe}
		var tried []string
		prevBoot := prepareSandboxBoot
		prepareSandboxBoot = func(_ context.Context, _ *client.Conn, a api.PrepareArgs) (api.PrepareResult, error) {
			tried = append(tried, a.Level)
			return api.PrepareResult{}, &proto.Error{Code: api.CodeSandboxBoot, Message: a.Level + " failed"}
		}
		t.Cleanup(func() { prepareSandboxBoot = prevBoot })

		h := client.Host{Name: "allfail", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-allfail"}}
		out, err := said(t, func() error {
			return addHostWithOptions(context.Background(), quietPrompts(), h, hostAddOpts{installYes: true, skipAgents: true})
		})
		if err != nil {
			t.Fatalf("addHostWithOptions(all fail): %v\n%s", err, out)
		}
		if strings.Join(tried, ",") != "microvm,gvisor,process" {
			t.Fatalf("boot levels tried = %v, want [microvm gvisor process] and never none", tried)
		}
		saved, err := client.FindHost("allfail")
		if err != nil {
			t.Fatal(err)
		}
		if saved.WallFloor != "" || saved.Prepared != nil {
			t.Fatalf("all-failed boot pinned %q / %+v, want empty floor", saved.WallFloor, saved.Prepared)
		}
	})

	t.Run("interactive microvm failure offers runsc-apparmor and upgrades fallback to gvisor", func(t *testing.T) {
		_, tr := withFake(t, nil)
		tr.Features = []string{"sandbox", api.FeaturePrepare}
		tr.Answers = map[string]any{"sandbox.probe": nestedProbe}
		ranRunscStep := false
		tr.OnRun = func(remote string) {
			if strings.Contains(remote, "runsc-apparmor") {
				ranRunscStep = true
			}
		}
		tr.OnRequest = func(op string) {
			if op == "sandbox.probe" && ranRunscStep {
				tr.SetAnswer("sandbox.probe", nestedGVisorReadyProbe)
			}
		}
		var tried []string
		prevBoot := prepareSandboxBoot
		prepareSandboxBoot = func(_ context.Context, _ *client.Conn, a api.PrepareArgs) (api.PrepareResult, error) {
			tried = append(tried, a.Level)
			if a.Level == api.LevelMicroVM {
				return api.PrepareResult{}, &proto.Error{Code: api.CodeSandboxBoot, Message: "the VMM exited"}
			}
			return api.PrepareResult{Level: a.Level, Driver: "gvisor", BootMS: 210, Arch: "arm64"}, nil
		}
		t.Cleanup(func() { prepareSandboxBoot = prevBoot })

		pr := &prompter{in: strings.NewReader("y\n"), out: io.Discard, on: true}
		h := client.Host{Name: "vm3", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-vm3"}}
		out, err := said(t, func() error {
			return addHostWithOptions(context.Background(), pr, h, hostAddOpts{skipAgents: true})
		})
		if err != nil {
			t.Fatalf("addHostWithOptions(interactive fallback): %v\n%s", err, out)
		}
		if !ranRunscStep {
			t.Fatalf("interactive fallback did not run runsc-apparmor:\n%s", out)
		}
		if strings.Join(tried, ",") != "microvm,gvisor" {
			t.Fatalf("boot levels tried = %v, want [microvm gvisor]", tried)
		}
		saved, err := client.FindHost("vm3")
		if err != nil {
			t.Fatal(err)
		}
		if saved.WallFloor != api.LevelGVisor || saved.Prepared == nil || saved.Prepared.Level != api.LevelGVisor {
			t.Fatalf("saved = %+v, want WallFloor=gvisor", saved)
		}
	})

	t.Run("--root-step print includes runsc-apparmor even when microvm probes OK and boots", func(t *testing.T) {
		tmp := t.TempDir()
		t.Chdir(tmp)
		_, tr := withFake(t, nil)
		tr.Features = []string{"sandbox", api.FeaturePrepare}
		tr.Answers = map[string]any{"sandbox.probe": nestedProbe}
		prevBoot := prepareSandboxBoot
		prepareSandboxBoot = func(_ context.Context, _ *client.Conn, a api.PrepareArgs) (api.PrepareResult, error) {
			return api.PrepareResult{Level: a.Level, Driver: "chv", BootMS: 350, Arch: "arm64"}, nil
		}
		t.Cleanup(func() { prepareSandboxBoot = prevBoot })

		h := client.Host{Name: "vm4", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-vm4"}}
		out, err := said(t, func() error {
			return addHostWithOptions(context.Background(), quietPrompts(), h, hostAddOpts{rootStepMode: "print", installYes: true, skipAgents: true})
		})
		if err != nil {
			t.Fatalf("addHostWithOptions(print runsc): %v\n%s", err, out)
		}
		sc, err := os.ReadFile(filepath.Join(tmp, brand.Name+"-root-vm4.sh"))
		if err != nil {
			t.Fatalf("expected printed runsc-apparmor root script: %v\n%s", err, out)
		}
		if !strings.Contains(string(sc), "runsc-apparmor") {
			t.Fatalf("printed root script missing runsc-apparmor:\n%s", string(sc))
		}
		saved, err := client.FindHost("vm4")
		if err != nil || saved.WallFloor != api.LevelMicroVM {
			t.Fatalf("saved = %+v (err=%v), want WallFloor=microvm", saved, err)
		}
	})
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
			return addHostWithOptions(ctx, quietPrompts(), h, hostAddOpts{rootStepMode: "print", installYes: true, skipAgents: true})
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
				tr.SetAnswer("sandbox.probe", kvmReadyProbe)
			}
		}

		ctx := context.Background()
		h := client.Host{Name: "desk", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-desk"}}
		out, err := said(t, func() error {
			return addHostWithOptions(ctx, quietPrompts(), h, hostAddOpts{rootStepMode: "run", installYes: true, skipAgents: true})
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
			return addHostWithOptions(ctx, quietPrompts(), h, hostAddOpts{rootStepMode: "run", installYes: true, skipAgents: true})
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
			return addHostWithOptions(ctx, quietPrompts(), h, hostAddOpts{rootStepMode: "run", installYes: true, skipAgents: true})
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
				tr.SetAnswer("sandbox.probe", kvmReadyProbe)
			}
		}

		ctx := context.Background()
		h := client.Host{Name: "slowbox", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-slow"}}
		var gotChecks []api.AgentCheck
		out, err := said(t, func() error {
			var cerr error
			gotChecks, _, cerr = connectHostWithOptions(ctx, os.Stderr, quietPrompts(), &h, client.PinOptions{AcceptFirstUse: true}, hostAddOpts{rootStepMode: "run", installYes: true, skipAgents: true}, func(string) (bool, error) { return true, nil }, nil)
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
