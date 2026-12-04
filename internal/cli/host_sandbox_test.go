package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

func TestPrintSandboxesBlockHints(t *testing.T) {
	var rows, hints bytes.Buffer
	p := api.CapProbe{
		OS: "linux", Arch: "amd64", Kernel: "6.8.0-45-generic",
		Systemd: 255, CgroupV2: true, Delegated: []string{"cpu", "memory", "pids"},
		User: "me", KVM: api.KVM{Present: true, Usable: false, Mode: "crw-rw----", Group: "kvm"},
		CPUVirt: "vmx", Bwrap: true, BwrapVersion: "0.9.0",
		LandlockABI: 4, Seccomp: true, UserNS: false, UserNSRestricted: true,
		DiskFree: 50 << 30, DiskFS: "xfs", Reflink: true,
		Walls: []api.WallProbe{{
			Driver: "process", Level: "process", OK: false,
			Reason: "Ubuntu's AppArmor user-namespace restriction blocks bubblewrap (kernel.apparmor_restrict_unprivileged_userns = 1)",
			Fix:    "sudo apt install apparmor-profiles && sudo cp /usr/share/apparmor/extra-profiles/bwrap-userns-restrict /etc/apparmor.d/ && sudo apparmor_parser -r /etc/apparmor.d/bwrap-userns-restrict",
		}},
	}
	printSandboxesBlock(&rows, &hints, "lab", p, "none")
	for _, want := range []string{
		"Sandboxes on lab:",
		"✓ kernel 6.8.0-45-generic, systemd 255, cgroup v2 with cpu, memory, pids",
		"✓ /dev/kvm present, Intel VT-x",
		"✕ /dev/kvm not open to me (crw-rw---- root kvm)",
		"✓ bubblewrap 0.9.0",
		"✕ user namespaces are restricted by AppArmor",
		"xfs with reflink",
		"Level now: none (floor: none). After setup: process.",
	} {
		if !strings.Contains(rows.String(), want) {
			t.Errorf("rows lacks %q:\n%s", want, rows.String())
		}
	}
	if !strings.Contains(hints.String(), "Try: sudo apt install apparmor-profiles") || !strings.Contains(hints.String(), "Try: sudo usermod -aG kvm me") {
		t.Errorf("hints =\n%s", hints.String())
	}

	// Also verify host show synonym suggestions work.
	if got, code := lineErr(t, "host", "info", "box"); code != 2 || !strings.Contains(got, `Did you mean "show"?`) || !strings.Contains(got, "Try: "+brand.Name+" host show box") {
		t.Errorf("host info synonym: exit %d\n%s", code, got)
	}
}

func TestPrintSandboxesBlockEdgeCases(t *testing.T) {
	t.Run("shell metacharacters in KVM user and group are quoted", func(t *testing.T) {
		var rows, hints bytes.Buffer
		p := api.CapProbe{
			OS:         "linux",
			User:       "me;id",
			HasSetfacl: true,
			KVM:        api.KVM{Present: true, Usable: false, Mode: "crw-rw----", Group: "kvm$(whoami)"},
		}
		printKVMLines(&rows, &hints, "lab", p)
		got := hints.String()
		want := "Try: sudo setfacl -m 'u:me;id:rw' /dev/kvm && sudo usermod -aG 'kvm$(whoami)' 'me;id'"
		if !strings.Contains(got, want) {
			t.Errorf("hints = %q, want substring %q", got, want)
		}
	})

	t.Run("empty KVM user keeps expandable $USER", func(t *testing.T) {
		var rows, hints bytes.Buffer
		p := api.CapProbe{
			OS:         "linux",
			HasSetfacl: true,
			KVM:        api.KVM{Present: true, Usable: false, Mode: "crw-rw----", Group: "kvm"},
		}
		printKVMLines(&rows, &hints, "lab", p)
		got := hints.String()
		want := `Try: sudo setfacl -m u:"$USER":rw /dev/kvm && sudo usermod -aG kvm "$USER"`
		if !strings.Contains(got, want) {
			t.Errorf("hints = %q, want substring %q", got, want)
		}
	})

	t.Run("stale KVM group membership points to reconnect instead of usermod", func(t *testing.T) {
		var rows, hints bytes.Buffer
		p := api.CapProbe{
			OS:   "linux",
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
		}
		printKVMLines(&rows, &hints, "ha", p)
		if !strings.Contains(rows.String(), "✕ /dev/kvm not open in this SSH session (admin is in kvm, but this session predates the change)") {
			t.Errorf("rows =\n%s", rows.String())
		}
		if !strings.Contains(hints.String(), "Try: "+brand.Name+" host test ha --reconnect") {
			t.Errorf("hints =\n%s", hints.String())
		}
		if strings.Contains(hints.String(), "usermod") {
			t.Errorf("stale-group hint should not re-suggest usermod:\n%s", hints.String())
		}
	})

	t.Run("missing KVM without CPU virtualisation flags adds VM CPU hint", func(t *testing.T) {
		var rows, hints bytes.Buffer
		p := api.CapProbe{
			OS:      "linux",
			KVM:     api.KVM{Present: false},
			CPUVirt: "",
		}
		printKVMLines(&rows, &hints, "pve-vm", p)
		if !strings.Contains(rows.String(), "✕ no /dev/kvm") {
			t.Errorf("rows =\n%s", rows.String())
		}
		if !strings.Contains(hints.String(), "Try: "+api.NoKVMVirtHint) {
			t.Errorf("hints = %q, want %q", hints.String(), "Try: "+api.NoKVMVirtHint)
		}

		// When the CPU already advertises vmx/svm, do not add the Proxmox CPU hint.
		rows.Reset()
		hints.Reset()
		p.CPUVirt = "vmx"
		printKVMLines(&rows, &hints, "pve-vm", p)
		if strings.Contains(hints.String(), api.NoKVMVirtHint) {
			t.Errorf("unexpected NoKVMVirtHint when CPUVirt=vmx:\n%s", hints.String())
		}
	})

	t.Run("bwrap with missing Landlock and working userns has no duplicate rows", func(t *testing.T) {
		var rows, hints bytes.Buffer
		p := api.CapProbe{
			OS: "linux", Kernel: "6.12.0",
			Bwrap: true, BwrapVersion: "0.11.0",
			LandlockABI: 0, Seccomp: true, UserNS: true,
			Walls: []api.WallProbe{{
				Driver: "process", Level: "process", OK: false,
				Reason: "Landlock is not enabled on this kernel",
				Fix:    "boot a kernel with Landlock enabled (CONFIG_SECURITY_LANDLOCK and lsm=landlock)",
			}},
		}
		printProcessWallLines(&rows, &hints, p)
		if n := strings.Count(rows.String(), "Landlock is not enabled"); n != 1 {
			t.Errorf("expected 1 Landlock failure row, got %d:\n%s", n, rows.String())
		}
		if n := strings.Count(hints.String(), "Try:"); n != 1 {
			t.Errorf("expected 1 Try: hint, got %d:\n%s", n, hints.String())
		}
	})

	t.Run("bwrap with missing Landlock and failing userns does not reuse Landlock fix for userns", func(t *testing.T) {
		var rows, hints bytes.Buffer
		p := api.CapProbe{
			OS: "linux", Kernel: "6.12.0",
			Bwrap: true, BwrapVersion: "0.11.0",
			LandlockABI: 0, Seccomp: true, UserNS: false, UserNSRestricted: true,
			Walls: []api.WallProbe{{
				Driver: "process", Level: "process", OK: false,
				Reason: "Landlock is not enabled on this kernel",
				Fix:    "boot a kernel with Landlock enabled (CONFIG_SECURITY_LANDLOCK and lsm=landlock)",
			}},
		}
		printProcessWallLines(&rows, &hints, p)
		if !strings.Contains(hints.String(), "apparmor-profiles") {
			t.Errorf("expected AppArmor hint for restricted userns, got:\n%s", hints.String())
		}
		if strings.Count(hints.String(), "sudo") != 1 {
			t.Errorf("expected single sudo command in AppArmor fallback hint, got:\n%s", hints.String())
		}
		if strings.Contains(hints.String(), "CONFIG_SECURITY_LANDLOCK") {
			t.Errorf("Landlock proc.Fix leaked into userns hint:\n%s", hints.String())
		}
	})

	t.Run("Ubuntu 24.04 missing bwrap prints one sudo command Try hint", func(t *testing.T) {
		var rows, hints bytes.Buffer
		wantCmd := "sudo sh -c 'apt-get update && apt-get install -y bubblewrap apparmor-profiles apparmor-utils && install -m 0644 /usr/share/apparmor/extra-profiles/bwrap-userns-restrict /etc/apparmor.d/bwrap-userns-restrict && apparmor_parser -r /etc/apparmor.d/bwrap-userns-restrict'"
		p := api.CapProbe{
			OS: "linux", Kernel: "6.8.0-45-generic",
			Bwrap: false, LandlockABI: 4, Seccomp: true,
			UserNS: false, UserNSRestricted: true,
			Walls: []api.WallProbe{{
				Driver: "process", Level: "process", OK: false,
				Reason: "bubblewrap (bwrap) is not installed",
				Fix:    wantCmd,
			}},
		}
		printProcessWallLines(&rows, &hints, p)
		if !strings.Contains(rows.String(), "bubblewrap (bwrap) is not installed") {
			t.Errorf("rows =\n%s", rows.String())
		}
		if !strings.Contains(hints.String(), "Try: "+wantCmd) {
			t.Errorf("hints =\n%s", hints.String())
		}
		if strings.Count(hints.String(), "sudo") != 1 {
			t.Errorf("expected one sudo command in hints, got:\n%s", hints.String())
		}
	})

	t.Run("non-Linux host prints single Linux requirement row", func(t *testing.T) {
		var rows, hints bytes.Buffer
		p := api.CapProbe{OS: "darwin", Arch: "arm64"}
		printProcessWallLines(&rows, &hints, p)
		if !strings.Contains(rows.String(), "✕ process walls require Linux") {
			t.Errorf("rows =\n%s", rows.String())
		}
		if strings.Contains(rows.String(), "bubblewrap") || strings.Contains(rows.String(), "Landlock") {
			t.Errorf("unexpected Linux-specific rows on darwin:\n%s", rows.String())
		}
		if !strings.Contains(hints.String(), "Lima VM") {
			t.Errorf("hints =\n%s", hints.String())
		}
	})

	t.Run("gVisor OK prints version and platform", func(t *testing.T) {
		var rows, hints bytes.Buffer
		p := api.CapProbe{
			OS: "linux",
			Walls: []api.WallProbe{{
				Driver:  "gvisor",
				Level:   api.LevelGVisor,
				Version: "release-20261123.1",
				OK:      true,
				Facts:   map[string]string{"platform": "systrap", "runsc": "/opt/gvisor/runsc"},
			}},
		}
		printGVisorLine(&rows, &hints, p)
		if !strings.Contains(rows.String(), "✓ gVisor release-20261123.1 (systrap)") {
			t.Errorf("rows =\n%s", rows.String())
		}
		if hints.Len() != 0 {
			t.Errorf("unexpected hints:\n%s", hints.String())
		}
	})

	t.Run("gVisor installed but blocked by AppArmor prints failure and Try sudo fix", func(t *testing.T) {
		var rows, hints bytes.Buffer
		fixCmd := `sudo sh -c 'printf "%s" "$1" > "$2" && chmod 0644 "$2" && apparmor_parser -r "$2"' _ 'profile' '/etc/apparmor.d/` + brand.Name + `-runsc'`
		p := api.CapProbe{
			OS: "linux",
			Walls: []api.WallProbe{{
				Driver: "gvisor",
				Level:  api.LevelGVisor,
				OK:     false,
				Reason: "Ubuntu's AppArmor user-namespace restriction blocks runsc (kernel.apparmor_restrict_unprivileged_userns = 1)",
				Fix:    fixCmd,
				Facts:  map[string]string{"platform": "systrap", "runsc": "/opt/gvisor/runsc"},
			}},
		}
		printSandboxesBlock(&rows, &hints, "ubuntu-vps", p, "process")
		if !strings.Contains(rows.String(), "✕ gVisor: Ubuntu's AppArmor user-namespace restriction blocks runsc") {
			t.Errorf("rows =\n%s", rows.String())
		}
		if !strings.Contains(hints.String(), "Try: "+fixCmd) {
			t.Errorf("hints =\n%s", hints.String())
		}
	})

	t.Run("gVisor not installed stays quiet in Sandboxes block", func(t *testing.T) {
		var rows, hints bytes.Buffer
		p := api.CapProbe{
			OS: "linux",
			Walls: []api.WallProbe{{
				Driver: "gvisor",
				Level:  api.LevelGVisor,
				OK:     false,
				Reason: "pinned runsc release-20261123.1 is not installed in the artefact store",
				Fix:    brand.HostBinary + " wall install gvisor",
				Facts:  map[string]string{"platform": "systrap"},
			}},
		}
		printGVisorLine(&rows, &hints, p)
		if rows.Len() != 0 || hints.Len() != 0 {
			t.Errorf("expected no output when runsc is absent; rows=%q hints=%q", rows.String(), hints.String())
		}
	})

	t.Run("microvm OK prints Cloud Hypervisor version", func(t *testing.T) {
		var rows bytes.Buffer
		p := api.CapProbe{
			OS: "linux",
			Walls: []api.WallProbe{{
				Driver:  "chv",
				Level:   api.LevelMicroVM,
				Version: "55.0",
				OK:      true,
			}},
		}
		printMicroVMLine(&rows, p)
		if !strings.Contains(rows.String(), "✓ Cloud Hypervisor 55.0") {
			t.Errorf("rows = %q", rows.String())
		}
	})

	t.Run("host show names missing optional acl and uidmap packages on KVM host", func(t *testing.T) {
		var rows, hints bytes.Buffer
		p := api.CapProbe{
			OS:           "linux",
			KVM:          api.KVM{Present: true, Usable: false},
			HasSetfacl:   false,
			HasNewuidmap: false,
		}
		printMissingHostPackages(&rows, &hints, p)
		if !strings.Contains(rows.String(), "Optional host packages missing: acl, uidmap") {
			t.Errorf("rows = %q", rows.String())
		}
		if !strings.Contains(hints.String(), "Try: sudo apt install acl uidmap") {
			t.Errorf("hints = %q", hints.String())
		}
	})

	t.Run("EC2 Nitro Sandboxes spec 14.2.4 display and missing acl hint", func(t *testing.T) {
		var rows, hints bytes.Buffer
		p := api.CapProbe{
			OS:           "linux",
			Arch:         "arm64",
			Kernel:       "6.18.51-120.162.amzn2023.aarch64",
			Distro:       "Amazon Linux 2023",
			Systemd:      252,
			CgroupV2:     true,
			Delegated:    []string{"cpu", "memory", "pids"},
			User:         "ec2-user",
			HasSetfacl:   true,
			Virt:         "amazon",
			Bwrap:        true,
			BwrapVersion: "0.11.0",
			LandlockABI:  5,
			Seccomp:      true,
			UserNS:       true,
			Nitro: &api.Nitro{
				Present: true,
				Usable:  false,
				Pools:   map[string]int64{"vcpus": 8, "vcpu_budget": 40},
			},
			Walls: []api.WallProbe{
				{
					Driver: "nitro",
					Level:  api.LevelMicroVM,
					OK:     false,
					Facts: map[string]string{
						"nitro_present": "true",
						"nitro_usable":  "false",
						"device_mode":   "crw-rw----",
						"device_owner":  "root",
						"device_group":  "root",
					},
				},
				{Driver: "process", Level: api.LevelProcess, OK: true},
			},
		}
		printSandboxesBlock(&rows, &hints, "ec2", p, "")
		for _, want := range []string{
			"Sandboxes on ec2:",
			"✕ no /dev/kvm",
			"✓ Nitro Sandboxes: /dev/nitro_enclaves present, 8 vCPUs give a budget of 40",
			"✕ /dev/nitro_enclaves not open to ec2-user (crw-rw---- root root)",
			"Level now: process. After one root step: microvm (nitro).",
		} {
			if !strings.Contains(rows.String(), want) {
				t.Errorf("rows lacks %q:\n%s", want, rows.String())
			}
		}
		if !strings.Contains(hints.String(), "Try: sudo setfacl -m u:ec2-user:rw /dev/nitro_enclaves") {
			t.Errorf("hints = %q, want setfacl Try hint", hints.String())
		}

		// When acl is missing on Amazon Linux, printMissingHostPackages suggests dnf install -y acl.
		var pkgRows, pkgHints bytes.Buffer
		pNoACL := p
		pNoACL.HasSetfacl = false
		printMissingHostPackages(&pkgRows, &pkgHints, pNoACL)
		if !strings.Contains(pkgRows.String(), "Optional host packages missing: acl") ||
			!strings.Contains(pkgHints.String(), "Try: sudo dnf install -y acl") {
			t.Errorf("missing acl on Nitro: rows=%q hints=%q", pkgRows.String(), pkgHints.String())
		}

		// Ready nitro wall prints Nitro Sandboxes (Firecracker) version.
		var readyRows bytes.Buffer
		printMicroVMLine(&readyRows, api.CapProbe{
			OS:    "linux",
			Walls: []api.WallProbe{{Driver: "nitro", Level: api.LevelMicroVM, Version: "1.18.0", OK: true}},
		})
		if !strings.Contains(readyRows.String(), "✓ Nitro Sandboxes (Firecracker) 1.18.0") {
			t.Errorf("ready nitro microvm line = %q", readyRows.String())
		}
	})
}

func TestPrintMicroVMLineFirecrackerAndPriority(t *testing.T) {
	var buf bytes.Buffer
	printMicroVMLine(&buf, api.CapProbe{
		Walls: []api.WallProbe{
			{Driver: "chv", Level: api.LevelMicroVM, OK: false, Reason: "kernel < 6.8"},
			{Driver: "firecracker", Level: api.LevelMicroVM, Version: "1.18.0", OK: true},
		},
	})
	if got := buf.String(); !strings.Contains(got, "✓ Firecracker 1.18.0") {
		t.Fatalf("firecracker line = %q, want Firecracker 1.18.0", got)
	}

	// On 6.18 where both chv and firecracker pass, chv appears first and wins.
	buf.Reset()
	printMicroVMLine(&buf, api.CapProbe{
		Walls: []api.WallProbe{
			{Driver: "chv", Level: api.LevelMicroVM, Version: "55.0", OK: true},
			{Driver: "firecracker", Level: api.LevelMicroVM, Version: "1.18.0", OK: true},
		},
	})
	if got := buf.String(); !strings.Contains(got, "✓ Cloud Hypervisor 55.0") {
		t.Fatalf("both-ok line = %q, want Cloud Hypervisor 55.0", got)
	}
}
