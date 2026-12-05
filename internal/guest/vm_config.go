package guest

import (
	"encoding/base64"
	"errors"
	"fmt"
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

func parseMicroVMFlags(args []string) (vmBootConfig, error) {
	var cfg vmBootConfig
	var firstErr error
	recordErr := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for i := 0; i < len(args); i++ {
		next, err := applyMicroVMFlag(&cfg, args, i)
		recordErr(err)
		i = next
	}
	if firstErr != nil {
		return cfg, firstErr
	}
	if cfg.WorkspaceGuest != "" {
		clean, err := api.CheckGuestWorkspacePath(cfg.WorkspaceGuest, cfg.guestHome())
		if err != nil {
			return cfg, fmt.Errorf("invalid --workspace-b64 path: %w", err)
		}
		cfg.WorkspaceGuest = clean
	}
	return cfg, nil
}

func applyMicroVMFlag(cfg *vmBootConfig, args []string, i int) (int, error) {
	a := args[i]
	switch a {
	case "--self-test":
		cfg.SelfTest = true
		return i, nil
	case "--keep-system":
		cfg.KeepSystem = true
		return i, nil
	case "--sudo":
		cfg.Sudo = true
		return i, nil
	case "--docker":
		cfg.Docker = true
		return i, nil
	case "--poweroff-reboot":
		cfg.PowerOffReboot = true
		return i, nil
	}
	if name, val, hasEq := strings.Cut(a, "="); hasEq {
		_, err := applyMicroVMValueFlag(cfg, name, val)
		return i, err
	}
	if i+1 < len(args) {
		handled, err := applyMicroVMValueFlag(cfg, a, args[i+1])
		if handled {
			return i + 1, err
		}
		return i, nil
	}
	if a == "--guest-home-b64" || a == "--workspace-b64" {
		return i, fmt.Errorf("%s requires a value", a)
	}
	return i, nil
}

func applyMicroVMValueFlag(cfg *vmBootConfig, name, val string) (bool, error) {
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
		raw, err := decodeB64Path(val)
		if err != nil {
			return true, fmt.Errorf("invalid --guest-home-b64: %w", err)
		}
		clean, err := api.CheckGuestHomePath(raw)
		if err != nil {
			return true, fmt.Errorf("invalid --guest-home-b64 path: %w", err)
		}
		cfg.GuestHome = clean
	case "--workspace-b64":
		raw, err := decodeB64Path(val)
		if err != nil {
			return true, fmt.Errorf("invalid --workspace-b64: %w", err)
		}
		cfg.WorkspaceGuest = raw
	default:
		return false, nil
	}
	return true, nil
}

func isSafeVirtioBlockName(name string) bool {
	return len(name) == 3 && name[0] == 'v' && name[1] == 'd' && name[2] >= 'a' && name[2] <= 'z'
}

var maxGuestPathB64Bytes = base64.RawURLEncoding.EncodedLen(api.MaxGuestPathBytes)

func decodeB64Path(enc string) (string, error) {
	if enc == "" {
		return "", errors.New("empty base64 path")
	}
	if len(enc) > maxGuestPathB64Bytes {
		return "", fmt.Errorf("encoded path is %d bytes, over the %d-byte limit", len(enc), maxGuestPathB64Bytes)
	}
	b, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return "", fmt.Errorf("decode base64 path: %w", err)
	}
	return string(b), nil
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
