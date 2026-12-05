package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/firecracker"
	"github.com/iamlakshya/simstim/internal/wall/gvisor"
	"github.com/iamlakshya/simstim/internal/wallpins"
)

func formatWallProbeStatus(ok bool, version, reason string) (mark, detail string) {
	if !ok {
		return "✕", reason
	}
	detail = "ready"
	if version != "" {
		detail += " (" + version + ")"
	}
	return "✓", detail
}

func runWall(args []string) error {
	usageErr := host.UserError("usage",
		fmt.Sprintf("usage: %s wall <probe [--json] | install <gvisor|microvm|firecracker>>", brand.HostBinary),
		fmt.Sprintf("run %s wall probe or %s wall install microvm", brand.HostBinary, brand.HostBinary))
	if len(args) == 0 {
		return usageErr
	}
	if args[0] == "install" {
		return runWallInstall(args[1:])
	}
	if args[0] != "probe" {
		return usageErr
	}
	flags, err := parseFlagsOnly("wall probe", args[1:], fmt.Sprintf("run %s wall probe [--json]", brand.HostBinary), "--json")
	if err != nil {
		return err
	}
	probes := wall.ProbeDrivers(context.Background(), host.AllWallDrivers())
	if flags["--json"] {
		return printJSON(wall.ToAPIProbes(probes))
	}
	for _, p := range probes {
		mark, detail := formatWallProbeStatus(p.OK, p.Version, p.Reason)
		fmt.Printf("  %s %-10s %-8s %s\n", mark, p.Driver, p.Level, detail)
		if !p.OK && p.Fix != "" {
			fmt.Printf("    Try: %s\n", p.Fix)
		}
	}
	return nil
}

func runWallInstall(args []string) error {
	if len(args) != 1 {
		return host.UserError("usage",
			fmt.Sprintf("usage: %s wall install <gvisor|microvm|firecracker>", brand.HostBinary),
			fmt.Sprintf("run %s wall install microvm (or gvisor)", brand.HostBinary))
	}
	switch args[0] {
	case "gvisor":
		p, err := gvisor.EnsureRuntime(context.Background(), runtime.GOARCH)
		if err != nil {
			return err
		}
		fmt.Printf("installed gVisor %s at %s\n", gvisor.PinnedRelease, p)
		return nil
	case "microvm":
		if preferFirecrackerForKernel(wall.KernelRelease()) {
			return installFirecrackerRuntime()
		}
		return installCHVRuntime()
	case chv.DriverName:
		return installCHVRuntime()
	case firecracker.DriverName:
		return installFirecrackerRuntime()
	default:
		return host.UserError("usage",
			fmt.Sprintf("unknown wall %q", args[0]),
			fmt.Sprintf("run %s wall install microvm (or gvisor, firecracker)", brand.HostBinary))
	}
}

func preferFirecrackerForKernel(release string) bool {
	// Cloud Hypervisor wins whenever the host kernel meets CHVMinHostKernel
	// (including 6.18); Firecracker covers older supported kernels (5.10, 6.1).
	maj, minVal, ok := api.ParseKernelMajorMinor(release)
	if !ok || wallpins.CHVHostKernelSupported(maj, minVal) {
		return false
	}
	return wallpins.FirecrackerHostKernelSupported(maj, minVal)
}

func helperAndVTPaths() (exe, vtPath, vtName string, err error) {
	exe, err = os.Executable()
	if err != nil {
		return "", "", "", host.UserError("host_helper", fmt.Sprintf("locate host helper binary: %v", err), "reinstall the host helper")
	}
	cand := filepath.Join(filepath.Dir(exe), brand.VTBinary)
	if fi, serr := os.Stat(cand); serr == nil && !fi.IsDir() {
		vtPath, vtName = cand, brand.VTBinary
	}
	return exe, vtPath, vtName, nil
}

func printMicroVMInstallResult(driverName, runtimeLabel, vmmVersion, kernelVersion, toolsFS, dir string) {
	if toolsFS == "" {
		toolsFS = "erofs"
	}
	fmt.Printf("installed microvm runtime %s (%s v%s, kernel %s, tools %s) at %s\n",
		runtimeLabel, driverName, vmmVersion, kernelVersion, toolsFS, dir)
}

func installCHVRuntime() error {
	exe, vtPath, vtName, err := helperAndVTPaths()
	if err != nil {
		return err
	}
	res, err := chv.InstallRuntime(context.Background(), chv.InstallOptions{
		Arch:      runtime.GOARCH,
		HelperBin: exe,
		ShadowVT:  vtPath,
		VTName:    vtName,
	})
	if err != nil {
		return err
	}
	var toolsFS string
	if res.Tools != nil {
		toolsFS = res.Tools.FSType
	}
	printMicroVMInstallResult("cloud-hypervisor", chv.RuntimeLabel, res.VMMVersion, res.KernelVersion, toolsFS, res.Dir)
	return nil
}

func installFirecrackerRuntime() error {
	exe, vtPath, vtName, err := helperAndVTPaths()
	if err != nil {
		return err
	}
	res, err := firecracker.InstallRuntime(context.Background(), firecracker.InstallOptions{
		Arch:      runtime.GOARCH,
		HelperBin: exe,
		ShadowVT:  vtPath,
		VTName:    vtName,
	})
	if err != nil {
		return err
	}
	var toolsFS string
	if res.Tools != nil {
		toolsFS = res.Tools.FSType
	}
	printMicroVMInstallResult("firecracker", firecracker.RuntimeLabel, res.VMMVersion, res.KernelVersion, toolsFS, res.Dir)
	return nil
}
