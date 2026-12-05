package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/apparmor"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/wallpins"
)

// printSandboxesBlock prints the "Sandboxes on <host>" summary of isolation
// spec 14.2.1. Status rows go to rows (stdout in doctor/show, stderr in add),
// and Try: hints go to hints (stderr).
func printSandboxesBlock(rows, hints io.Writer, hostName string, p api.CapProbe, floor string) {
	p = client.CleanCapProbe(p)
	fmt.Fprintf(rows, "Sandboxes on %s:\n", hostName)
	printSystemSummaryLine(rows, p)
	printKVMLines(rows, hints, hostName, p)
	printNitroLines(rows, hints, p)
	printMicroVMLine(rows, p)
	printGVisorLine(rows, hints, p)
	printProcessWallLines(rows, hints, p)
	printDiskLine(rows, p)
	printCheckpointsLine(rows, p)
	now, afterRoot := api.LevelsFor(p, api.RuntimeStatus{})
	nowLabel := now
	if now == api.LevelMicroVM && p.SeparateAccounts {
		nowLabel = api.LevelMicroVM + " (own account)"
	}
	levelLine := "  Level now: " + nowLabel
	if floor != "" {
		levelLine += " (floor: " + floor + ")"
	}
	levelLine += "."
	if nitroUnlocksMicroVMDisplay(p, now, afterRoot) {
		levelLine += " After one root step: microvm (nitro)."
	} else if afterRoot != now {
		levelLine += " After setup: " + afterRoot + "."
	}
	fmt.Fprintln(rows, levelLine)
}

func printSystemSummaryLine(rows io.Writer, p api.CapProbe) {
	var parts []string
	if p.Kernel != "" {
		parts = append(parts, "kernel "+p.Kernel)
	}
	if p.Systemd > 0 {
		parts = append(parts, fmt.Sprintf("systemd %d", p.Systemd))
	}
	if p.CgroupV2 {
		if len(p.Delegated) > 0 {
			parts = append(parts, "cgroup v2 with "+strings.Join(p.Delegated, ", "))
		} else {
			parts = append(parts, "cgroup v2")
		}
	}
	if len(parts) > 0 {
		fmt.Fprintf(rows, "  ✓ %s\n", strings.Join(parts, ", "))
	}
}

func printMissingKVMLines(rows, hints io.Writer, p api.CapProbe) {
	detail := "no /dev/kvm"
	if p.Virt != "" {
		detail += ": this " + p.Virt + " guest has no nested virtualisation"
	}
	fmt.Fprintf(rows, "  ✕ %s\n", detail)
	if p.CPUVirt == "" && (p.OS == "" || p.OS == "linux") {
		fmt.Fprintf(hints, "    Try: %s\n", api.NoKVMVirtHint)
	}
}

func printKVMLines(rows, hints io.Writer, hostName string, p api.CapProbe) {
	if !p.KVM.Present {
		printMissingKVMLines(rows, hints, p)
		return
	}
	virtLabel := ""
	switch p.CPUVirt {
	case "vmx":
		virtLabel = ", Intel VT-x"
	case "svm":
		virtLabel = ", AMD-V"
	}
	fmt.Fprintf(rows, "  ✓ /dev/kvm present%s\n", virtLabel)
	if !p.KVM.Usable {
		mode := p.KVM.Mode
		if mode == "" {
			mode = "restricted"
		}
		group := p.KVM.Group
		if group == "" {
			group = "kvm"
		}
		user := p.User
		if user == "" {
			user = "$USER"
		}
		if p.KVM.StaleGroup() {
			fmt.Fprintf(rows, "  ✕ /dev/kvm not open in this SSH session (%s is in %s, but this session predates the change)\n", user, group)
			if hostName != "" {
				fmt.Fprintf(hints, "    Try: %s host test %s --reconnect\n", brand.Name, client.ShellQuote(hostName))
			} else {
				fmt.Fprintf(hints, "    Try: Reconnect or restart your login session on the host.\n")
			}
			return
		}
		fmt.Fprintf(rows, "  ✕ /dev/kvm not open to %s (%s root %s)\n", user, mode, group)
		qGroup := client.ShellQuote(group)
		qUser, qACL := formatSetfaclUserSpec(p.User)
		if p.HasSetfacl {
			fmt.Fprintf(hints, "    Try: sudo setfacl -m %s /dev/kvm && sudo usermod -aG %s %s\n", qACL, qGroup, qUser)
		} else {
			fmt.Fprintf(hints, "    Try: sudo usermod -aG %s %s (then reboot or restart your login session)\n", qGroup, qUser)
		}
	}
}

func formatSetfaclUserSpec(user string) (qUser, qACL string) {
	if user == "" {
		return `"$USER"`, `u:"$USER":rw`
	}
	qUser = client.ShellQuote(user)
	if qUser != user || strings.ContainsAny(user, ":/") {
		return qUser, client.ShellQuote("u:" + user + ":rw")
	}
	return qUser, "u:" + user + ":rw"
}

func printNitroLines(rows, hints io.Writer, p api.CapProbe) {
	if p.Nitro == nil || !p.Nitro.Present {
		return
	}
	detail := "Nitro Sandboxes: /dev/nitro_enclaves present"
	if vcpus := p.Nitro.Pools["vcpus"]; vcpus > 0 {
		budget := p.Nitro.Pools["vcpu_budget"]
		if budget <= 0 {
			budget = vcpus * wallpins.NitroVCPUMultiplier
		}
		detail += fmt.Sprintf(", %d vCPUs give a budget of %d", vcpus, budget)
	}
	if slots := p.Nitro.Pools["pcie_slots"]; slots > 0 {
		detail += fmt.Sprintf(", %d PCIe slots", slots)
	}
	if memBytes := p.Nitro.Pools["mem_pool_bytes"]; memBytes > 0 {
		if memBytes >= 1<<30 {
			detail += fmt.Sprintf(", %.1f GiB pool", float64(memBytes)/(1<<30))
		} else {
			detail += fmt.Sprintf(", %d MiB pool", memBytes>>20)
		}
	}
	fmt.Fprintf(rows, "  ✓ %s\n", detail)
	if p.Nitro.Usable {
		return
	}
	user := p.User
	if user == "" {
		user = "$USER"
	}
	meta := nitroDeviceMetaLabel(p.Walls)
	fmt.Fprintf(rows, "  ✕ /dev/nitro_enclaves not open to %s (%s)\n", user, meta)
	if p.HasSetfacl {
		_, qACL := formatSetfaclUserSpec(p.User)
		fmt.Fprintf(hints, "    Try: sudo setfacl -m %s %s\n", qACL, wallpins.NitroDevicePath)
		return
	}
	fmt.Fprintf(hints, "    Try: %s\n", aclInstallCommand(p.Distro))
}

func nitroDeviceMetaLabel(walls []api.WallProbe) string {
	for _, w := range walls {
		if w.Driver != wallpins.NitroDriverName {
			continue
		}
		mode := w.Facts["device_mode"]
		owner := w.Facts["device_owner"]
		group := w.Facts["device_group"]
		if mode != "" {
			if owner == "" {
				owner = "root"
			}
			if group == "" {
				group = "root"
			}
			return mode + " " + owner + " " + group
		}
	}
	return "crw-rw---- root root"
}

func nitroUnlocksMicroVMDisplay(p api.CapProbe, now, afterRoot string) bool {
	if now == api.LevelMicroVM || p.Nitro == nil || !p.Nitro.Present || p.Nitro.Usable {
		return false
	}
	if afterRoot == api.LevelMicroVM {
		return true
	}
	for _, w := range p.Walls {
		if w.Driver == wallpins.NitroDriverName && w.Level == api.LevelMicroVM && !w.OK &&
			w.Facts["nitro_present"] == "true" && w.Facts["nitro_usable"] == "false" {
			return true
		}
	}
	return false
}

func aclInstallCommand(distro string) string {
	return pkgInstallCommand(distro, "acl")
}

func pkgInstallCommand(distro string, pkgs ...string) string {
	low := strings.ToLower(distro)
	mapped := make([]string, len(pkgs))
	for i, pkg := range pkgs {
		mapped[i] = mapHostPackageName(low, pkg)
	}
	joined := strings.Join(mapped, " ")
	switch {
	case strings.Contains(low, "fedora"), strings.Contains(low, "red hat"), strings.Contains(low, "rhel"),
		strings.Contains(low, "centos"), strings.Contains(low, "rocky"), strings.Contains(low, "alma"),
		strings.Contains(low, "amazon"):
		return "sudo dnf install -y " + joined
	case strings.Contains(low, "alpine"):
		return "sudo apk add " + joined
	case strings.Contains(low, "arch"):
		return "sudo pacman -S " + joined
	case strings.Contains(low, "suse"):
		return "sudo zypper install -y " + joined
	default:
		return "sudo apt install " + joined
	}
}

func mapHostPackageName(lowDistro, pkg string) string {
	if pkg != "uidmap" {
		return pkg
	}
	switch {
	case strings.Contains(lowDistro, "fedora"), strings.Contains(lowDistro, "red hat"), strings.Contains(lowDistro, "rhel"),
		strings.Contains(lowDistro, "centos"), strings.Contains(lowDistro, "rocky"), strings.Contains(lowDistro, "alma"),
		strings.Contains(lowDistro, "amazon"), strings.Contains(lowDistro, "suse"):
		return "shadow-utils"
	case strings.Contains(lowDistro, "alpine"):
		return "shadow-uidmap"
	case strings.Contains(lowDistro, "arch"):
		return "shadow"
	default:
		return "uidmap"
	}
}

func printMicroVMLine(rows io.Writer, p api.CapProbe) {
	for _, w := range p.Walls {
		if w.Level != api.LevelMicroVM || !w.OK {
			continue
		}
		var detail string
		switch w.Driver {
		case "", "chv":
			detail = "Cloud Hypervisor"
		case "firecracker":
			detail = "Firecracker"
		case wallpins.NitroDriverName:
			detail = "Nitro Sandboxes (Firecracker)"
		default:
			detail = w.Driver
		}
		if w.Version != "" {
			detail += " " + w.Version
		}
		fmt.Fprintf(rows, "  ✓ %s\n", detail)
		return
	}
}

func printGVisorLine(rows, hints io.Writer, p api.CapProbe) {
	for _, w := range p.Walls {
		if w.Level != api.LevelGVisor {
			continue
		}
		if w.OK {
			detail := "gVisor"
			if w.Version != "" {
				detail += " " + w.Version
			}
			if plat := w.Facts["platform"]; plat != "" {
				detail += " (" + plat + ")"
			}
			fmt.Fprintf(rows, "  ✓ %s\n", detail)
			return
		}
		if w.Facts["runsc"] != "" {
			reason := w.Reason
			if reason == "" {
				reason = "not ready"
			}
			fmt.Fprintf(rows, "  ✕ gVisor: %s\n", reason)
			if w.Fix != "" {
				fmt.Fprintf(hints, "    Try: %s\n", w.Fix)
			}
		}
		return
	}
}

func printProcessWallLines(rows, hints io.Writer, p api.CapProbe) {
	if p.OS != "" && p.OS != "linux" {
		fmt.Fprintf(rows, "  ✕ process walls require Linux\n")
		fmt.Fprintf(hints, "    Try: Use a Linux host, or run inside a Lima VM on macOS.\n")
		return
	}
	var proc *api.WallProbe
	for i := range p.Walls {
		if p.Walls[i].Level == api.LevelProcess {
			proc = &p.Walls[i]
			break
		}
	}
	if p.Bwrap {
		ver := p.BwrapVersion
		if ver == "" {
			ver = "installed"
		}
		fmt.Fprintf(rows, "  ✓ bubblewrap %s\n", ver)
	} else {
		fmt.Fprintf(rows, "  ✕ bubblewrap (bwrap) is not installed\n")
		fix := "Install the bubblewrap package."
		if proc != nil && proc.Fix != "" && strings.Contains(proc.Reason, "bubblewrap") {
			fix = proc.Fix
		}
		fmt.Fprintf(hints, "    Try: %s\n", fix)
	}

	var okParts []string
	if p.LandlockABI >= 1 {
		okParts = append(okParts, fmt.Sprintf("Landlock ABI %d", p.LandlockABI))
	}
	if p.Seccomp {
		okParts = append(okParts, "seccomp")
	}
	if p.UserNS {
		if p.UserNSRestricted {
			okParts = append(okParts, "user namespaces (AppArmor profile active)")
		} else {
			okParts = append(okParts, "user namespaces")
		}
	}
	if len(okParts) > 0 {
		fmt.Fprintf(rows, "  ✓ %s\n", strings.Join(okParts, ", "))
	}

	if kernelTooOld(p.Kernel) {
		fmt.Fprintf(rows, "  ✕ kernel %s is older than Linux 5.13\n", p.Kernel)
		fmt.Fprintf(hints, "    Try: Upgrade the host kernel to Linux 5.13 or later.\n")
	}
	if p.LandlockABI < 1 {
		fmt.Fprintf(rows, "  ✕ Landlock is not enabled on this kernel\n")
		fmt.Fprintf(hints, "    Try: Boot a Linux 5.13 or later kernel with Landlock enabled.\n")
	}
	if !p.Seccomp {
		fmt.Fprintf(rows, "  ✕ seccomp filters are not available\n")
		fmt.Fprintf(hints, "    Try: Run on a Linux host with CONFIG_SECCOMP_FILTER enabled.\n")
	}
	printUserNSLine(rows, hints, p, proc)
}

func kernelTooOld(release string) bool {
	maj, minVal, ok := api.ParseKernelMajorMinor(release)
	return ok && (maj < 5 || (maj == 5 && minVal < 13))
}

func procFailedOnUserNS(p api.CapProbe, proc *api.WallProbe) bool {
	return proc != nil && !proc.OK && p.Bwrap && p.LandlockABI >= 1 && p.Seccomp && !kernelTooOld(p.Kernel)
}

func printUserNSLine(rows, hints io.Writer, p api.CapProbe, proc *api.WallProbe) {
	if !p.UserNS {
		if p.UserNSRestricted {
			fmt.Fprintf(rows, "  ✕ user namespaces are restricted by AppArmor (kernel.apparmor_restrict_unprivileged_userns = 1)\n")
			if procFailedOnUserNS(p, proc) && proc.Fix != "" {
				fmt.Fprintf(hints, "    Try: %s\n", proc.Fix)
			} else if p.Bwrap {
				fmt.Fprintf(hints, "    Try: %s\n", apparmor.FallbackCmd())
			}
			return
		}
		fmt.Fprintf(rows, "  ✕ unprivileged user namespaces are not available\n")
		if procFailedOnUserNS(p, proc) && proc.Fix != "" {
			fmt.Fprintf(hints, "    Try: %s\n", proc.Fix)
		} else {
			fmt.Fprintf(hints, "    Try: Enable unprivileged user namespaces on this host.\n")
		}
		return
	}
	if p.Bwrap && proc != nil && !proc.OK {
		alreadyShown := (kernelTooOld(p.Kernel) && strings.Contains(proc.Reason, "5.13")) ||
			(p.LandlockABI < 1 && strings.Contains(proc.Reason, "Landlock")) ||
			(!p.Seccomp && strings.Contains(proc.Reason, "seccomp"))
		if !alreadyShown {
			fmt.Fprintf(rows, "  ✕ %s\n", proc.Reason)
			if proc.Fix != "" {
				fmt.Fprintf(hints, "    Try: %s\n", proc.Fix)
			}
		}
	}
}

func printDiskLine(rows io.Writer, p api.CapProbe) {
	if p.DiskFree <= 0 {
		return
	}
	detail := fmt.Sprintf("%.1f GiB free in ~/.local/share/%s", float64(p.DiskFree)/(1<<30), brand.Name)
	if p.DiskFS != "" {
		detail += ", " + p.DiskFS
		if p.Reflink {
			detail += " with reflink"
		}
	}
	fmt.Fprintf(rows, "  ✓ %s\n", detail)
}

func printCheckpointsLine(rows io.Writer, p api.CapProbe) {
	if p.DiskFS == "" {
		return
	}
	if p.Reflink {
		fmt.Fprintf(rows, "  ✓ checkpoints: on (%s with reflink)\n", p.DiskFS)
		return
	}
	fmt.Fprintf(rows, "  – checkpoints: off, %s cannot clone files (use XFS with reflinks or Btrfs)\n", p.DiskFS)
}

func printWallDrivers(rows, hints io.Writer, walls []api.WallProbe) {
	for _, w := range client.CleanWallProbes(walls) {
		mark := "✓"
		detail := "ok"
		if w.Version != "" {
			detail += " (" + w.Version + ")"
		}
		if !w.OK {
			mark = "✕"
			detail = w.Reason
		}
		fmt.Fprintf(rows, "  %s %-10s %-8s %s\n", mark, w.Driver, w.Level, detail)
		if !w.OK && w.Fix != "" {
			fmt.Fprintf(hints, "    Try: %s\n", w.Fix)
		}
	}
}
