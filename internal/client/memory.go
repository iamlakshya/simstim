package client

import (
	"context"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
)

// MemoryAuto is a NewArgs.MemoryMax that asks for the host's default even
// when config.toml names a size, as `new --memory-max auto` does. NewSession
// sends it as 0. A resume sends it as it is (api.MemoryAuto).
const MemoryAuto = api.MemoryAuto

// ParseMemoryFlag reads the size of `new --memory-max` or `--memory`: "auto"
// for the host's default (MemoryAuto), or a size such as "4G".
func ParseMemoryFlag(v string) (int64, error) {
	return ParseMemoryFlagNamed("--memory-max", v)
}

// ParseMemoryFlagNamed parses a memory flag with the caller's flag name in
// error messages.
func ParseMemoryFlagNamed(flagName, v string) (int64, error) {
	n, err := api.ParseMemoryMax(v)
	if err != nil {
		return 0, &UserError{Msg: flagName + ": " + err.Error(), Hint: "Pass auto, or a size of 256M or more: " + api.MemorySizes + ".", Code: "bad_value", Kind: KindUsage}
	}
	if n == 0 {
		return MemoryAuto, nil
	}
	return n, nil
}

// SandboxSizes holds resolved session size defaults from Settings and Host.
type SandboxSizes struct {
	CPUs           int
	Memory         int64
	DiskMax        int64
	Checkpoints    *int
	IdleStop       string
	IdleKeepMemory *bool
	CopyMax        int64
	CPMax          int64
	SeedMax        int64
	MaxRun         time.Duration
}

type rawSandboxSizes struct {
	cpus           int
	mem            string
	disk           string
	checkpoints    *int
	idle           string
	idleKeepMemory *bool
	copyMax        string
	cpMax          string
	seedMax        string
	maxRun         string
}

func mergeRawSandboxSizes(s Settings, h Host) (rawSandboxSizes, error) {
	raw := rawSandboxSizes{
		cpus:           s.Sandbox.CPUs,
		mem:            s.Sandbox.Memory,
		disk:           s.Sandbox.DiskMax,
		checkpoints:    cloneIntPtr(s.Sandbox.Checkpoints),
		idle:           s.Sandbox.IdleStop,
		idleKeepMemory: cloneBoolPtr(s.Sandbox.IdleKeepMemory),
		copyMax:        s.Sandbox.CopyMax,
		cpMax:          s.Sandbox.CPMax,
		seedMax:        s.Sandbox.SeedMax,
		maxRun:         s.Sandbox.MaxRun,
	}
	if h.Sandbox != nil {
		if h.Sandbox.CPUs < 0 {
			return raw, &UserError{Msg: "sandbox.cpus in hosts.toml must be positive", Hint: "Set sandbox.cpus to a positive whole number.", Code: "bad_config", Kind: KindUsage}
		}
		if h.Sandbox.CPUs > 0 {
			raw.cpus = h.Sandbox.CPUs
		}
		if h.Sandbox.Memory != "" {
			raw.mem = h.Sandbox.Memory
		}
		if h.Sandbox.DiskMax != "" {
			raw.disk = h.Sandbox.DiskMax
		}
		if h.Sandbox.Checkpoints != nil {
			raw.checkpoints = cloneIntPtr(h.Sandbox.Checkpoints)
		}
		if h.Sandbox.IdleStop != "" {
			raw.idle = h.Sandbox.IdleStop
		}
		if h.Sandbox.IdleKeepMemory != nil {
			raw.idleKeepMemory = cloneBoolPtr(h.Sandbox.IdleKeepMemory)
		}
		if h.Sandbox.CopyMax != "" {
			raw.copyMax = h.Sandbox.CopyMax
		}
		if h.Sandbox.CPMax != "" {
			raw.cpMax = h.Sandbox.CPMax
		}
		if h.Sandbox.SeedMax != "" {
			raw.seedMax = h.Sandbox.SeedMax
		}
		if h.Sandbox.MaxRun != "" {
			raw.maxRun = h.Sandbox.MaxRun
		}
	}
	if raw.cpus < 0 {
		return raw, &UserError{Msg: "sandbox.cpus in config must be positive", Hint: "Set sandbox.cpus to a positive whole number.", Code: "bad_config", Kind: KindUsage}
	}
	if raw.checkpoints != nil {
		if err := api.CheckCheckpoints(*raw.checkpoints); err != nil {
			return raw, &UserError{Msg: "sandbox.checkpoints in config: " + err.Error(), Hint: "Set sandbox.checkpoints to 0 (off) or a positive whole number such as 10.", Code: "bad_config", Kind: KindUsage}
		}
	}
	return raw, nil
}

// ResolveSandboxSizes merges [sandbox] settings from config.toml and hosts.toml
// (host layer wins over global config).
func ResolveSandboxSizes(s Settings, h Host) (SandboxSizes, error) {
	raw, err := mergeRawSandboxSizes(s, h)
	if err != nil {
		return SandboxSizes{}, err
	}
	out := SandboxSizes{
		CPUs:           raw.cpus,
		Checkpoints:    raw.checkpoints,
		IdleKeepMemory: cloneBoolPtr(raw.idleKeepMemory),
		CopyMax:        DefaultCopyInMaxBytes,
		CPMax:          DefaultCPMaxBytes,
		SeedMax:        DefaultSeedMaxBytes,
	}
	if raw.mem != "" {
		n, err := api.ParseMemoryMax(raw.mem)
		if err != nil {
			return out, &UserError{Msg: "sandbox.memory in config: " + err.Error(), Hint: `Set sandbox.memory to "auto" or a size of 256M or more (` + api.MemorySizes + ").", Code: "bad_config", Kind: KindUsage}
		}
		if n == 0 {
			out.Memory = MemoryAuto
		} else {
			out.Memory = n
		}
	}
	if raw.disk != "" {
		n, err := api.ParseByteSize(raw.disk, 1<<20)
		if err != nil {
			return out, &UserError{Msg: "sandbox.disk_max in config: " + err.Error(), Hint: "Set sandbox.disk_max to a size such as 10G.", Code: "bad_config", Kind: KindUsage}
		}
		out.DiskMax = n
	}
	if raw.idle != "" {
		if err := CheckIdleStop(raw.idle); err != nil {
			return out, &UserError{Msg: "sandbox.idle_stop in config: " + err.Error(), Hint: "Set sandbox.idle_stop to a duration of a minute or more (such as 30m or 2h), or never.", Code: "bad_config", Kind: KindUsage}
		}
		out.IdleStop = raw.idle
	}
	if raw.copyMax != "" {
		n, err := api.ParseByteSize(raw.copyMax, 1<<10)
		if err != nil {
			return out, &UserError{Msg: "sandbox.copy_max in config: " + err.Error(), Hint: "Set [sandbox] copy_max to a size such as 64M.", Code: "bad_config", Kind: KindUsage}
		}
		out.CopyMax = n
	}
	if raw.cpMax != "" {
		n, _, err := CheckCPMax(raw.cpMax)
		if err != nil {
			return out, err
		}
		out.CPMax = n
	}
	if raw.seedMax != "" {
		n, err := api.ParseByteSize(raw.seedMax, 1<<20)
		if err != nil {
			return out, &UserError{Msg: "sandbox.seed_max in config: " + err.Error(), Hint: "Set [sandbox] seed_max to a size such as 512M.", Code: "bad_config", Kind: KindUsage}
		}
		out.SeedMax = n
	}
	if raw.maxRun != "" {
		d, err := api.ParseRunDuration(raw.maxRun)
		if err != nil {
			return out, &UserError{Msg: "sandbox.max_run in config: " + err.Error(), Hint: `Set sandbox.max_run to a positive duration such as "4h" or "1m".`, Code: "bad_config", Kind: KindUsage}
		}
		out.MaxRun = d
	}
	return out, nil
}

// SettingsMemoryMax is [sessions] memory_max from s, in bytes, or 0 for the
// host's default.
func SettingsMemoryMax(s Settings) (int64, error) {
	return settingsMemoryMaxAt(s, settingsPath())
}

func settingsMemoryMaxAt(s Settings, cfgPath string) (int64, error) {
	n, err := api.ParseMemoryMax(s.Sessions.MemoryMax)
	if err != nil {
		if cfgPath == "" {
			cfgPath = settingsPath()
		}
		return 0, &UserError{Msg: "memory_max in config.toml: " + err.Error(),
			Hint: `Set [sessions] memory_max to "auto", or to a size of 256M or more (` + api.MemorySizes + "), in " + cfgPath + ".", Code: "bad_config", Kind: KindUsage}
	}
	return n, nil
}

// EffectivePlaceNeed computes the effective placement memory, CPUs and disk
// for a session from sandbox sizes, optional explicit overrides, legacy
// [sessions] memory_max and agent defaults. An explicit MemoryAuto (-1)
// skips [sessions] memory_max just like NewSession does.
func EffectivePlaceNeed(s Settings, agentKind string, memOverride int64, hasMemOverride bool, cpusOverride int, hasCPUsOverride bool) (mem int64, cpus int, disk int64, err error) {
	mem, _, cpus, disk, err = effectivePlaceNeedWithAuto(s, agentKind, memOverride, hasMemOverride, cpusOverride, hasCPUsOverride)
	return mem, cpus, disk, err
}

func effectivePlaceNeedWithAuto(s Settings, agentKind string, memOverride int64, hasMemOverride bool, cpusOverride int, hasCPUsOverride bool) (mem int64, memAuto bool, cpus int, disk int64, err error) {
	sizes, err := ResolveSandboxSizes(s, Host{})
	if err != nil {
		return 0, false, 0, 0, err
	}
	return effectivePlaceNeedFromSizesWithAuto(s, sizes, agentKind, memOverride, hasMemOverride, cpusOverride, hasCPUsOverride)
}

func effectivePlaceNeedFromSizesWithAuto(s Settings, sizes SandboxSizes, agentKind string, memOverride int64, hasMemOverride bool, cpusOverride int, hasCPUsOverride bool) (mem int64, memAuto bool, cpus int, disk int64, err error) {
	defCPUs, defMem := agents.DefaultSize(agentKind)
	mem = sizes.Memory
	if hasMemOverride {
		mem = memOverride
	}
	switch {
	case mem > 0:
		// explicit size wins
	case mem == MemoryAuto:
		mem = defMem
		memAuto = true
	default:
		sm, serr := SettingsMemoryMax(s)
		if serr != nil {
			return 0, false, 0, 0, serr
		}
		if sm > 0 {
			mem = sm
		} else {
			mem = defMem
			memAuto = true
		}
	}
	cpus = sizes.CPUs
	if hasCPUsOverride {
		cpus = cpusOverride
	}
	if cpus <= 0 {
		cpus = defCPUs
	}
	return mem, memAuto, cpus, sizes.DiskMax, nil
}

// withMemoryMaxContext fills a's memory cap from config.toml under ctx's Store
// when the caller left it at 0, failing closed when config.toml cannot be read
// or parsed. It turns MemoryAuto into the 0 that hosts read as their default.
func withMemoryMaxContext(ctx context.Context, a NewArgs) (NewArgs, error) {
	switch {
	case a.MemoryMax < 0:
		a.MemoryMax = 0
	case a.MemoryMax == 0:
		st := storeFromContext(ctx)
		s, err := st.LoadSettingsStrict()
		if err != nil {
			return a, err
		}
		n, err := settingsMemoryMaxAt(s, st.SettingsPath())
		if err != nil {
			return a, err
		}
		a.MemoryMax = n
	}
	return a, nil
}

// withMemoryMax fills a's memory cap from the default Store's config.toml when
// the caller left it at 0.
func withMemoryMax(a NewArgs) (NewArgs, error) {
	return withMemoryMaxContext(context.Background(), a)
}
