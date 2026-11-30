package client

import (
	"strings"
)

// Placement strategy, wake policy and cost class constants (isolation spec 8.4, 14.10.5).
const (
	StrategySpread = "spread"
	StrategyPack   = "pack"

	WakeAsk    = "ask"
	WakeAlways = "always"
	WakeNever  = "never"

	CostFree = "free"
	CostPaid = "paid"

	WakeClassAwake = "awake"
	WakeClassFree  = "free"
	WakeClassPaid  = "paid"
	WakeClassNone  = "none"
)

// PlacementSettings configures `new auto` in config.toml's [placement] table
// (isolation spec 8.4, 14.10.5).
type PlacementSettings struct {
	// Strategy chooses how `new auto` orders hosts with equal wake class,
	// penalty, preference, image cache and locality: "spread" (most free room
	// first, the default) or "pack" (tightest fit first).
	Strategy string `toml:"strategy"`
	// Wake sets whether `new auto` may wake stopped hosts when no awake host
	// fits: "ask" (free wakes run automatically; paid wakes ask, the default),
	// "always" (wake paid hosts without asking) or "never" (fail instead).
	Wake string `toml:"wake"`
	// Prefer lists saved host names in preference order for `new auto`. Named
	// hosts rank ahead of unnamed hosts in the same wake and penalty band.
	Prefer []string `toml:"prefer"`
}

// HostPlace configures how `new auto` treats a saved host in hosts.toml
// (isolation spec 8.4).
type HostPlace struct {
	// Pool says whether `new auto` may pick this host. Defaults to true for
	// non-shared hosts and false for shared hosts (E2B or label tier=shared).
	Pool *bool `toml:"pool,omitempty"`
	// Features lists capabilities this host offers for `new auto --need`, such
	// as ["gpu", "large-disk"].
	Features []string `toml:"features,omitempty"`
	// Mandatory lists features a request must name with `--need` before
	// `new auto` will pick this host (for example ["gpu"] to reserve a GPU
	// machine for GPU work).
	Mandatory []string `toml:"mandatory,omitempty"`
	// Cost overrides the wake cost class for this host: "free" (local VM or
	// container) or "paid" (cloud VM or billed sandbox).
	Cost string `toml:"cost,omitempty"`
	// MaxSandboxes caps how many sandboxes `new auto` may place on this host at
	// once. 0 means no cap.
	MaxSandboxes int `toml:"max_sandboxes,omitempty"`
}

// CanWake reports whether the client can start or resume h when it is stopped.
func (h Host) CanWake() bool {
	if h.Machine != nil && strings.TrimSpace(h.Machine.Provider) != "" {
		return true
	}
	return h.Provider != nil && strings.TrimSpace(h.Provider.Script) != "" && h.Provider.WakeOnAttach
}

// WakeCost returns the wake cost class of h ("free", "paid", or "" when h
// cannot be woken). [host.place] cost overrides provider defaults (spec 14.10.5).
func (h Host) WakeCost() string {
	if !h.CanWake() {
		return ""
	}
	if h.Place != nil {
		if c := strings.ToLower(strings.TrimSpace(h.Place.Cost)); c == CostFree || c == CostPaid {
			return c
		}
	}
	if h.Machine != nil {
		switch strings.ToLower(strings.TrimSpace(h.Machine.Provider)) {
		case "lima", "docker":
			return CostFree
		default:
			return CostPaid
		}
	}
	if h.Provider != nil {
		if c := strings.ToLower(strings.TrimSpace(h.Provider.Cost)); c == CostFree || c == CostPaid {
			return c
		}
		return CostPaid
	}
	return ""
}

// WakeDescription returns a short label for paid-wake prompts (e.g. "e2b" or
// "provider script").
func (h Host) WakeDescription() string {
	if h.Machine != nil && strings.TrimSpace(h.Machine.Provider) != "" {
		return h.Machine.Provider
	}
	if h.Provider != nil && strings.TrimSpace(h.Provider.Script) != "" {
		return "provider script"
	}
	return "host"
}

// InPool reports whether h belongs to the `new auto` candidate pool for a
// request with allowShared (--need tier=shared), along with the skip reason
// when false (isolation spec 8.4, 14.8.2, 14.10.5).
func (h Host) InPool(allowShared bool) (bool, string) {
	if h.IsSessionMachine() {
		return false, "per-session machine"
	}
	if h.Place != nil && h.Place.Pool != nil {
		if *h.Place.Pool {
			return true, ""
		}
		return false, "excluded from pool (place.pool = false)"
	}
	if IsSharedHost(h) {
		if allowShared {
			return true, ""
		}
		return false, "shared host (pass --need tier=shared)"
	}
	return true, ""
}
