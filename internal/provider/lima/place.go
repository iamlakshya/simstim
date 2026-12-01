package lima

import "github.com/iamlakshya/simstim/internal/provider"

// Capabilities declares Lima's lifecycle and onboarding defaults.
func (Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		NamedCleanup:    true,
		DefaultTrusted:  true,
		DefaultIdleStop: DefaultIdleStop,
	}
}

// DescribePlace describes Lima for the guided setup picker.
func (Provider) DescribePlace(probe provider.PlaceProbe) provider.PlaceInfo {
	ready := probe.Has != nil && probe.Has("limactl")
	info := provider.PlaceInfo{
		Title: "A local VM, with Lima",
		Ready: ready,
		Note:  "free, on this computer",
	}
	if !ready {
		info.Note = "limactl is not on your PATH"
		info.Steps = limaSteps(probe.GOOS)
	}
	return info
}

// limaSteps come from Lima's install guide, https://lima-vm.io/docs/installation/.
func limaSteps(goos string) []provider.PlaceStep {
	onMac := goos == "darwin"
	onLinux := goos == "linux"
	either := !onMac && !onLinux
	var s []provider.PlaceStep
	if onMac || either {
		s = append(s,
			provider.PlaceStep{Say: "On macOS, with Homebrew:", Run: "brew install lima"},
			provider.PlaceStep{Say: "or with MacPorts:", Run: "sudo port install lima"})
	}
	if onLinux || either {
		s = append(s,
			provider.PlaceStep{Say: "On Linux, with Homebrew:", Run: "brew install lima"},
			provider.PlaceStep{Say: "or with Nix:", Run: "nix-env -i lima"},
			provider.PlaceStep{Say: "On Linux, Lima runs VMs with QEMU: install it from your distribution's packages."})
	}
	return append(s, provider.PlaceStep{Say: "Other ways, such as the release archive, are in Lima's guide: https://lima-vm.io/docs/installation/"})
}
