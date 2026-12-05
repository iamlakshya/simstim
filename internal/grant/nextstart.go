package grant

import (
	"slices"
	"strconv"
	"strings"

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
	out := diffNextStartRuntime(prevPol, nextPol, running)
	if prevPol == nil {
		return out
	}
	return append(out, diffNextStartSandboxFields(prevPol.Sandbox, nextPol.Sandbox)...)
}

func diffNextStartRuntime(prevPol, nextPol *api.Policy, running RunningWallState) []NextStartChange {
	var out []NextStartChange
	if nextPol.Sandbox.Wall != "" && nextPol.Sandbox.Wall != "auto" && running.Wall != "" && nextPol.Sandbox.Wall != running.Wall {
		out = append(out, NextStartChange{Field: "sandbox.wall", OldValue: running.Wall, NewValue: nextPol.Sandbox.Wall})
	}
	if running.FromManifest {
		out = appendImageChange(out, running.Image, nextPol.Sandbox.Image)
		if nextPol.Sandbox.System != "" && running.System != "" && nextPol.Sandbox.System != running.System {
			out = append(out, NextStartChange{Field: "sandbox.system", OldValue: running.System, NewValue: nextPol.Sandbox.System})
		}
		if nextPol.Sandbox.PackageManagers != "" && running.PackageManagers != "" && nextPol.Sandbox.PackageManagers != running.PackageManagers {
			out = append(out, NextStartChange{Field: "sandbox.package_managers", OldValue: running.PackageManagers, NewValue: nextPol.Sandbox.PackageManagers})
		}
		return out
	}
	if prevPol == nil {
		return out
	}
	out = appendImageChange(out, prevPol.Sandbox.Image, nextPol.Sandbox.Image)
	out = appendStringChange(out, "sandbox.system", prevPol.Sandbox.System, nextPol.Sandbox.System)
	out = appendStringChange(out, "sandbox.package_managers", prevPol.Sandbox.PackageManagers, nextPol.Sandbox.PackageManagers)
	return out
}

func appendImageChange(out []NextStartChange, prevRaw, nextRaw string) []NextStartChange {
	nextTrim := strings.TrimSpace(nextRaw)
	if nextTrim == "" {
		return out
	}
	prev := normalizeNextStartImage(prevRaw)
	next := normalizeNextStartImage(nextTrim)
	if next == prev {
		return out
	}
	return append(out, NextStartChange{Field: "sandbox.image", OldValue: prev, NewValue: next})
}

func normalizeNextStartImage(ref string) string {
	r := strings.TrimSpace(ref)
	if r == "" || r == "default" {
		return "default"
	}
	return r
}

func diffNextStartSandboxFields(prev, next api.LayerSandbox) []NextStartChange {
	var out []NextStartChange
	out = appendStringChange(out, "sandbox.memory", prev.Memory, next.Memory)
	out = appendStringChange(out, "sandbox.disk_max", prev.DiskMax, next.DiskMax)
	if !equalIntPtr(next.CPUs, prev.CPUs) && next.CPUs != nil {
		oldStr := ""
		if prev.CPUs != nil {
			oldStr = strconv.Itoa(*prev.CPUs)
		}
		out = append(out, NextStartChange{Field: "sandbox.cpus", OldValue: oldStr, NewValue: strconv.Itoa(*next.CPUs)})
	}
	out = appendStringChange(out, "sandbox.paste", prev.Paste, next.Paste)
	if !slices.Equal(next.Mounts, prev.Mounts) {
		out = append(out, NextStartChange{Field: "sandbox.mounts"})
	}
	if !slices.Equal(next.Secrets, prev.Secrets) {
		out = append(out, NextStartChange{Field: "sandbox.secrets"})
	}
	if !slices.Equal(next.SSHKeys, prev.SSHKeys) {
		out = append(out, NextStartChange{Field: "sandbox.ssh_keys"})
	}
	if prevD, nextD := boolPtrOrDefault(prev.Decoys, true), boolPtrOrDefault(next.Decoys, true); prevD != nextD {
		out = append(out, NextStartChange{Field: "sandbox.decoys", OldValue: strconv.FormatBool(prevD), NewValue: strconv.FormatBool(nextD)})
	}
	return out
}

func appendStringChange(out []NextStartChange, field, prev, next string) []NextStartChange {
	if next != prev && next != "" {
		return append(out, NextStartChange{Field: field, OldValue: prev, NewValue: next})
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
