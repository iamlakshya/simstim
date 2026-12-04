package host

import (
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/sandbox"
	"github.com/iamlakshya/simstim/internal/wallpins"
)

func checkNewSessionArgs(a NewArgs) error {
	if err := checkMemoryMax(a.MemoryMax); err != nil {
		return err
	}
	if err := checkCPUs(a.CPUs); err != nil {
		return err
	}
	if err := checkDiskMax(a.DiskMax); err != nil {
		return err
	}
	if err := checkUserEnv(a.Env); err != nil {
		return err
	}
	if len(a.InitialArgv) > 0 && strings.TrimSpace(a.InitialArgv[0]) == "" {
		return UserError("bad_request", "initial_argv cannot start with an empty program", "Update the client and try again.")
	}
	return checkUserEnv(a.SandboxEnv)
}

func launchProgram(argv, initialArgv []string) string {
	if len(initialArgv) > 0 {
		return initialArgv[0]
	}
	return argv[0]
}

func checkCPUs(cpus int) error {
	if cpus < api.CPUsAuto {
		return UserError("bad_cpus", fmt.Sprintf("invalid CPU cap %d", cpus), "Pass a positive whole number of CPUs, such as --cpus 2.")
	}
	return nil
}

func checkDiskMax(diskMax int64) error {
	if diskMax < 0 {
		return UserError("bad_disk_max", fmt.Sprintf("invalid disk cap %d", diskMax), "Pass a positive size such as 10G.")
	}
	return nil
}

func checkUserEnv(env map[string]string) error {
	for k, v := range env {
		if !validEnvKey(k) {
			return UserError("bad_env", fmt.Sprintf("invalid environment variable name %q", api.CleanText(k, 64)),
				"Use letters, digits and underscores, starting with a letter or underscore.")
		}
		if strings.ContainsRune(v, 0) {
			return UserError("bad_env", fmt.Sprintf("environment variable %q contains a NUL byte", k),
				"Remove NUL bytes from the variable value.")
		}
	}
	return nil
}

func validEnvKey(k string) bool {
	if k == "" {
		return false
	}
	for i := range len(k) {
		c := k[i]
		letter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		digit := c >= '0' && c <= '9'
		if i == 0 && !letter {
			return false
		}
		if !letter && !digit {
			return false
		}
	}
	return true
}

func resolveSessionLimits(askedMem int64, askedCPUs int, diskMax int64, kind string, walled bool) Limits {
	return resolveSessionLimitsForWall(askedMem, askedCPUs, diskMax, kind, walled, false, false)
}

func resolveSessionLimitsForWall(askedMem int64, askedCPUs int, diskMax int64, kind string, walled, microVM, nitroDriver bool) Limits {
	if askedMem < 0 {
		askedMem = 0
	}
	if askedCPUs < 0 {
		askedCPUs = 0
	}
	if walled {
		// Sandboxes keep any explicit requested size (never lowered; admission
		// refuses what does not fit, decision 0042). When no size is requested
		// (unset or "auto"), the agent default is capped at the host's session
		// ceiling for this wall so a default session fits on an empty small host
		// without shrinking to remaining free room when other sessions run.
		defCPUs, defMem := agents.DefaultSize(kind)
		mem := askedMem
		if mem == 0 {
			mem = walledDefaultMemory(defMem, microVM, nitroDriver)
		}
		cpus := askedCPUs
		if cpus == 0 {
			cpus = defCPUs
		}
		return Limits{
			MemoryMax:   mem,
			MemoryAsked: askedMem,
			CPUs:        cpus,
			CPUsAsked:   askedCPUs,
			DiskMax:     max(diskMax, 0),
		}
	}
	// Unwalled sessions keep decision 0024's rule: cap above the slice limit
	// is lowered to DefaultMemoryMax().
	return Limits{
		MemoryMax:   sessionMemoryMax(askedMem),
		MemoryAsked: askedMem,
		CPUs:        askedCPUs,
		CPUsAsked:   askedCPUs,
		DiskMax:     max(diskMax, 0),
	}
}

func walledDefaultMemory(agentDefault int64, microVM, nitroDriver bool) int64 {
	limit := admitMemoryLimit()
	mem := sandbox.DefaultWalledMemory(agentDefault, limit, microVM)
	if !nitroDriver || limit <= 0 || mem >= agentDefault {
		return mem
	}
	step := int64(wallpins.NitroMemoryStepMiB) << 20
	if step > 0 {
		mem = (mem / step) * step
	}
	if mem < int64(wallpins.NitroMinMemoryMiB)<<20 {
		return agentDefault
	}
	return mem
}
