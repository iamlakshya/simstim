package engine

import (
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

// SandboxPrepareInput holds the probed host inputs used by both CLI host
// prepare and the launcher wizard to decide wall floor, test-boot eligibility
// and HostPrepared persistence.
type SandboxPrepareInput struct {
	Probe          api.CapProbe
	RuntimeStatus  api.RuntimeStatus
	RuntimeLabel   string
	Arch           string
	RootPlan       client.RootStepPlan
	RequestedFloor string
	ProbeStale     bool
	PrepareFeature bool
	BootResult     *api.PrepareResult
	BootErr        error
	PreparedAt     time.Time
}

// SandboxPrepareDecision records the shared floor and HostPrepared decisions
// computed by DecideSandboxPrepare.
type SandboxPrepareDecision struct {
	NowLevel   string
	AfterRoot  string
	Target     string
	NeedBoot   bool
	WallFloor  string
	Prepared   *client.HostPrepared
	Verified   bool
	BootFailed bool
	Arch       string
}

// ResolveSandboxLevels computes the immediately usable wall level and the
// level reachable after root steps from probe, runtime status and root plan.
func ResolveSandboxLevels(probe api.CapProbe, rtStatus api.RuntimeStatus, plan client.RootStepPlan) (nowLevel, afterRoot string) {
	nowLevel, afterRoot = api.LevelsFor(probe, rtStatus)
	if nowLevel == "" {
		nowLevel = api.LevelNone
	}
	if afterRoot == "" {
		afterRoot = nowLevel
	}
	if plan.UnlocksLevel != "" && afterRoot == nowLevel {
		afterRoot = plan.UnlocksLevel
	}
	return nowLevel, afterRoot
}

// BuildHostPreparedRecord constructs the cached HostPrepared record from probe
// and optional sandbox.prepare test-boot metadata.
func BuildHostPreparedRecord(level, afterRoot string, probe api.CapProbe, rtLabel, fallbackArch string, boot *api.PrepareResult, at time.Time) *client.HostPrepared {
	rt := rtLabel
	if len(probe.Runtimes) > 0 {
		rt = probe.Runtimes[len(probe.Runtimes)-1]
	}
	arch := firstNonEmpty(probe.Arch, fallbackArch)
	mem := probe.MemTotal
	if boot != nil {
		clean := client.CleanPrepareResult(*boot)
		rt = firstNonEmpty(clean.Runtime, rt)
		arch = firstNonEmpty(clean.Arch, arch)
		if clean.MemTotal > 0 {
			mem = clean.MemTotal
		}
	}
	return &client.HostPrepared{
		Level:          level,
		LevelAfterRoot: afterRoot,
		Runtime:        rt,
		Arch:           arch,
		MemTotal:       mem,
		PreparedAt:     at,
	}
}

// DecideSandboxPrepare computes the shared wall-floor, test-boot and
// HostPrepared persistence outcome for Engine.PrepareHost/AddHost and the
// launcher wizard. When ProbeStale is true and no test boot verified the host,
// Prepared is left nil so stale capability records are never persisted.
func DecideSandboxPrepare(in SandboxPrepareInput) SandboxPrepareDecision {
	nowLevel, afterRoot := ResolveSandboxLevels(in.Probe, in.RuntimeStatus, in.RootPlan)
	target := in.RequestedFloor
	if target == "" {
		target = nowLevel
	}
	dec := SandboxPrepareDecision{
		NowLevel:  nowLevel,
		AfterRoot: afterRoot,
		Target:    target,
		Arch:      firstNonEmpty(in.Probe.Arch, in.Arch),
	}
	if in.BootErr != nil {
		dec.BootFailed = true
		return dec
	}
	if in.BootResult != nil {
		dec.Verified = true
		dec.WallFloor = target
		dec.Prepared = BuildHostPreparedRecord(target, afterRoot, in.Probe, in.RuntimeLabel, in.Arch, in.BootResult, in.PreparedAt)
		return dec
	}
	if target == api.LevelNone || !in.PrepareFeature {
		lvl := target
		if target == api.LevelNone {
			lvl = nowLevel
		}
		dec.WallFloor = target
		dec.Verified = target != api.LevelNone
		if !in.ProbeStale {
			dec.Prepared = BuildHostPreparedRecord(lvl, afterRoot, in.Probe, in.RuntimeLabel, in.Arch, nil, in.PreparedAt)
		}
		return dec
	}
	dec.NeedBoot = true
	return dec
}
