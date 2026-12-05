package main

import (
	"fmt"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/host"
)

func runDoctor(args []string) error {
	flags, err := parseFlagsOnly("doctor", args, fmt.Sprintf("run %s doctor [--json]", brand.HostBinary), "--json")
	if err != nil {
		return err
	}
	d := host.Doctor()
	if flags["--json"] {
		return printJSON(d)
	}
	fmt.Printf("%s %s on %s (%s, %s/%s)\n", brand.HostBinary, d.Version, d.Hostname, d.Distro, d.OS, d.Arch)
	for _, c := range d.Checks {
		mark := "✓"
		if !c.OK {
			mark = "✕"
		}
		fmt.Printf("  %s %-22s %s\n", mark, c.Name, c.Detail)
		if !c.OK && c.Fix != "" {
			fmt.Printf("    Try: %s\n", c.Fix)
		}
	}
	found := make([]string, 0, len(d.Agents))
	for k := range d.Agents {
		if v := d.AgentVersions[k]; v != "" {
			k += " " + v
		}
		found = append(found, k)
	}
	sort.Strings(found)
	fmt.Printf("  agents: %s\n", strings.Join(found, ", "))
	if len(d.Walls) > 0 {
		fmt.Println("  sandboxes:")
		for _, w := range d.Walls {
			mark, detail := formatWallProbeStatus(w.OK, w.Version, w.Reason)
			fmt.Printf("    %s %-10s (%s) %s\n", mark, w.Driver, w.Level, detail)
			if !w.OK && w.Fix != "" {
				fmt.Printf("      Try: %s\n", w.Fix)
			}
		}
	}
	return nil
}
