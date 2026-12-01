package grant

import (
	"fmt"
	"slices"

	"github.com/iamlakshya/simstim/internal/api"
)

// NextStartChange describes one sandbox policy field whose change cannot apply
// live to a running sandbox and takes effect at the next session start.
type NextStartChange struct {
	Field    string
	OldValue string
	NewValue string
}

// RunningWallState holds the live wall attributes of a running sandbox for
// DiffNextStartChanges. When FromManifest is true, image, system and
// package_managers are compared against the running manifest values rather than
// the previous merged policy.
type RunningWallState struct {
	Wall            string
	Image           string
	System          string
	PackageManagers string
	FromManifest    bool
}

// DiffNextStartChanges returns the ordered list of sandbox fields that differ
// between prevPol and nextPol (and running wall state) and require a restart.
// Both the host's live policy.replace handler and the client's policy apply
// preview share this function so their next-start classifications stay aligned.
func DiffNextStartChanges(prevPol, nextPol *api.Policy, running RunningWallState) []NextStartChange {
	if nextPol == nil {
		return nil
	}
	var out []NextStartChange
	if nextPol.Sandbox.Wall != "" && nextPol.Sandbox.Wall != "auto" && running.Wall != "" && nextPol.Sandbox.Wall != running.Wall {
		out = append(out, NextStartChange{Field: "sandbox.wall", OldValue: running.Wall, NewValue: nextPol.Sandbox.Wall})
	}
	if running.FromManifest {
		if nextPol.Sandbox.Image != "" && nextPol.Sandbox.Image != "default" && nextPol.Sandbox.Image != running.Image {
			out = append(out, NextStartChange{Field: "sandbox.image", OldValue: running.Image, NewValue: nextPol.Sandbox.Image})
		}
		if nextPol.Sandbox.System != "" && running.System != "" && nextPol.Sandbox.System != running.System {
			out = append(out, NextStartChange{Field: "sandbox.system", OldValue: running.System, NewValue: nextPol.Sandbox.System})
		}
		if nextPol.Sandbox.PackageManagers != "" && running.PackageManagers != "" && nextPol.Sandbox.PackageManagers != running.PackageManagers {
			out = append(out, NextStartChange{Field: "sandbox.package_managers", OldValue: running.PackageManagers, NewValue: nextPol.Sandbox.PackageManagers})
		}
	} else if prevPol != nil {
		if nextPol.Sandbox.Image != prevPol.Sandbox.Image && nextPol.Sandbox.Image != "" {
			out = append(out, NextStartChange{Field: "sandbox.image", OldValue: prevPol.Sandbox.Image, NewValue: nextPol.Sandbox.Image})
		}
		if nextPol.Sandbox.System != prevPol.Sandbox.System && nextPol.Sandbox.System != "" {
			out = append(out, NextStartChange{Field: "sandbox.system", OldValue: prevPol.Sandbox.System, NewValue: nextPol.Sandbox.System})
		}
		if nextPol.Sandbox.PackageManagers != prevPol.Sandbox.PackageManagers && nextPol.Sandbox.PackageManagers != "" {
			out = append(out, NextStartChange{Field: "sandbox.package_managers", OldValue: prevPol.Sandbox.PackageManagers, NewValue: nextPol.Sandbox.PackageManagers})
		}
	}
	if prevPol == nil {
		return out
	}
	if nextPol.Sandbox.Memory != prevPol.Sandbox.Memory && nextPol.Sandbox.Memory != "" {
		out = append(out, NextStartChange{Field: "sandbox.memory", OldValue: prevPol.Sandbox.Memory, NewValue: nextPol.Sandbox.Memory})
	}
	if nextPol.Sandbox.DiskMax != prevPol.Sandbox.DiskMax && nextPol.Sandbox.DiskMax != "" {
		out = append(out, NextStartChange{Field: "sandbox.disk_max", OldValue: prevPol.Sandbox.DiskMax, NewValue: nextPol.Sandbox.DiskMax})
	}
	if !equalIntPtr(nextPol.Sandbox.CPUs, prevPol.Sandbox.CPUs) && nextPol.Sandbox.CPUs != nil {
		oldStr := ""
		if prevPol.Sandbox.CPUs != nil {
			oldStr = fmt.Sprintf("%d", *prevPol.Sandbox.CPUs)
		}
		out = append(out, NextStartChange{Field: "sandbox.cpus", OldValue: oldStr, NewValue: fmt.Sprintf("%d", *nextPol.Sandbox.CPUs)})
	}
	if nextPol.Sandbox.Paste != prevPol.Sandbox.Paste && nextPol.Sandbox.Paste != "" {
		out = append(out, NextStartChange{Field: "sandbox.paste", OldValue: prevPol.Sandbox.Paste, NewValue: nextPol.Sandbox.Paste})
	}
	if !slices.Equal(nextPol.Sandbox.Mounts, prevPol.Sandbox.Mounts) {
		out = append(out, NextStartChange{Field: "sandbox.mounts"})
	}
	if !slices.Equal(nextPol.Sandbox.Secrets, prevPol.Sandbox.Secrets) {
		out = append(out, NextStartChange{Field: "sandbox.secrets"})
	}
	if !slices.Equal(nextPol.Sandbox.SSHKeys, prevPol.Sandbox.SSHKeys) {
		out = append(out, NextStartChange{Field: "sandbox.ssh_keys"})
	}
	if prevD, nextD := boolPtrOrDefault(prevPol.Sandbox.Decoys, true), boolPtrOrDefault(nextPol.Sandbox.Decoys, true); prevD != nextD {
		out = append(out, NextStartChange{Field: "sandbox.decoys", OldValue: fmt.Sprintf("%t", prevD), NewValue: fmt.Sprintf("%t", nextD)})
	}
	return out
}

func boolPtrOrDefault(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

func equalIntPtr(a, b *int) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}
