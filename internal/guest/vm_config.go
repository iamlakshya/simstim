package guest

import (
	"encoding/base64"
	"path/filepath"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
)

type vmBootConfig struct {
	SelfTest       bool
	KeepSystem     bool
	Sudo           bool
	Docker         bool
	PowerOffReboot bool
	AgentsDev      string
	SessionDev     string
	GuestHome      string
	WorkspaceGuest string
}

func (c vmBootConfig) guestHome() string {
	if c.GuestHome != "" {
		return c.GuestHome
	}
	return api.DefaultGuestHome
}

func (c vmBootConfig) workspaceGuest() string {
	if c.WorkspaceGuest != "" {
		return c.WorkspaceGuest
	}
	return "/work"
}

func parseMicroVMFlags(args []string) vmBootConfig {
	var cfg vmBootConfig
	for i := 0; i < len(args); i++ {
		i = applyMicroVMFlag(&cfg, args, i)
	}
	if cfg.WorkspaceGuest != "" {
		if clean, err := api.CheckGuestWorkspacePath(cfg.WorkspaceGuest, cfg.guestHome()); err == nil {
			cfg.WorkspaceGuest = clean
		} else {
			cfg.WorkspaceGuest = ""
		}
	}
	return cfg
}

func applyMicroVMFlag(cfg *vmBootConfig, args []string, i int) int {
	a := args[i]
	switch a {
	case "--self-test":
		cfg.SelfTest = true
		return i
	case "--keep-system":
		cfg.KeepSystem = true
		return i
	case "--sudo":
		cfg.Sudo = true
		return i
	case "--docker":
		cfg.Docker = true
		return i
	case "--poweroff-reboot":
		cfg.PowerOffReboot = true
		return i
	}
	if name, val, hasEq := strings.Cut(a, "="); hasEq {
		applyMicroVMValueFlag(cfg, name, val)
		return i
	}
	if i+1 < len(args) && applyMicroVMValueFlag(cfg, a, args[i+1]) {
		return i + 1
	}
	return i
}

func applyMicroVMValueFlag(cfg *vmBootConfig, name, val string) bool {
	switch name {
	case "--agents-dev":
		if isSafeVirtioBlockName(val) {
			cfg.AgentsDev = val
		}
	case "--session-dev":
		if isSafeVirtioBlockName(val) {
			cfg.SessionDev = val
		}
	case "--guest-home-b64":
		if raw, ok := decodeB64Path(val); ok {
			if clean, err := api.CheckGuestHomePath(raw); err == nil {
				cfg.GuestHome = clean
			}
		}
	case "--workspace-b64":
		if raw, ok := decodeB64Path(val); ok {
			cfg.WorkspaceGuest = raw
		}
	default:
		return false
	}
	return true
}

func isSafeVirtioBlockName(name string) bool {
	return len(name) == 3 && name[0] == 'v' && name[1] == 'd' && name[2] >= 'a' && name[2] <= 'z'
}

func decodeB64Path(enc string) (string, bool) {
	if enc == "" || len(enc) > 1024 {
		return "", false
	}
	b, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return "", false
	}
	return string(b), true
}

// allAgentStateDirs returns the sorted, deduplicated union of clean relative
// StateDirs across the built-in agent table (isolation spec 7.1).
func allAgentStateDirs() []string {
	seen := map[string]struct{}{}
	var dirs []string
	for _, a := range agents.All() {
		for _, raw := range a.StateDirs {
			rel := filepath.ToSlash(filepath.Clean(strings.TrimSpace(raw)))
			if rel == "" || rel == "." || strings.HasPrefix(rel, "/") || rel == ".." || strings.HasPrefix(rel, "../") {
				continue
			}
			if _, ok := seen[rel]; ok {
				continue
			}
			seen[rel] = struct{}{}
			dirs = append(dirs, rel)
		}
	}
	sort.Strings(dirs)
	return dirs
}
