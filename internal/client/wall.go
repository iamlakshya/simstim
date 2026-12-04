package client

import (
	"context"
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// WallAuto asks new sessions to run at the host's floor (or the strongest level
// probed on a host without a saved floor).
const WallAuto = "auto"

// WallPlan is the resolved sandbox wall for a new session (isolation spec 6.1,
// 8.2 rule 5, 8.4, 9.3, Q5, Q6, Q90).
type WallPlan struct {
	Level          string
	Floor          string
	Downgraded     bool
	DowngradedFrom string
	UnpinnedNotice string
	RaisedNotice   string
}

// ParseWallSetting validates a sandbox.wall value ("auto", "none", "process",
// "gvisor" or "microvm") and returns it normalised to lowercase.
func ParseWallSetting(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" || v == WallAuto {
		return WallAuto, nil
	}
	lvl, err := api.ParseLevel(v)
	if err != nil {
		return "", &UserError{
			Msg:  fmt.Sprintf("unknown wall level %q", raw),
			Hint: `Use "auto", "none", "process", "gvisor" or "microvm".`,
			Code: "bad_value",
			Kind: KindUsage,
		}
	}
	return lvl.String(), nil
}

// IsSharedHost reports whether h is a shared host (such as an E2B sandbox or a
// host labelled tier=shared), where `new` never picks `process` without
// `--downgrade` (decision 0062).
func IsSharedHost(h Host) bool {
	if h.Machine != nil && strings.EqualFold(strings.TrimSpace(h.Machine.Provider), "e2b") {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(h.Labels["tier"]), "shared")
}

// ResolveWall decides the wall level for a new session on host h given
// settings s, optional --wall flag flagWall, --downgrade, and a lazy probe
// callback invoked only when h.WallFloor is empty.
//
// Rules (isolation spec 6.1, 8.2 rule 5, 8.4, 9.3, Q5, Q6, Q90):
//   - "--wall plain" passes through as the test-only supervisor driver.
//   - A host with wall_floor uses it as the floor without probing.
//   - A host without wall_floor probes on start, uses the strongest level found
//     without pinning, and returns UnpinnedNotice pointing to host add / host set.
//   - On a shared host, the minimum level without --downgrade is gvisor (Q5).
//   - A config layer below the host's floor is raised to the floor with
//     RaisedNotice (Q90); a config layer above the floor raises the target.
//   - Running at "none" or below the minimum level requires downgrade; without
//     it, ResolveWall returns a UserError with code "wall_floor" (KindRefused).
func ResolveWall(h Host, s Settings, flagWall string, downgrade bool, probe func() (api.WallLevel, error)) (WallPlan, error) {
	flag := strings.ToLower(strings.TrimSpace(flagWall))
	if flag == "plain" {
		return WallPlan{Level: "plain"}, nil
	}
	var explicitLevel api.WallLevel
	hasExplicit := false
	if flag != "" && flag != WallAuto {
		lvl, err := api.ParseLevel(flag)
		if err != nil {
			return WallPlan{}, &UserError{
				Msg:  fmt.Sprintf("unknown wall %q", flagWall),
				Hint: "Use --wall auto, --wall process, --wall gvisor, --wall microvm, or --wall none.",
				Code: "bad_value",
				Kind: KindUsage,
			}
		}
		explicitLevel = lvl
		hasExplicit = true
	}

	cfgLevel, cfgSource, hasCfg, err := resolveConfigWall(s, h)
	if err != nil {
		return WallPlan{}, err
	}

	var floor api.WallLevel
	var unpinnedNotice string
	if rawFloor := strings.TrimSpace(h.WallFloor); rawFloor != "" {
		floor, err = api.ParseLevel(rawFloor)
		if err != nil {
			return WallPlan{}, &UserError{
				Msg:  fmt.Sprintf("host %s has invalid wall_floor %q", h.Name, h.WallFloor),
				Hint: fmt.Sprintf("%s config check, or %s host set %s floor=process", brand.Name, brand.Name, ShellWord(h.Name)),
				Code: "bad_value",
				Kind: KindUsage,
			}
		}
	} else {
		if probe == nil {
			return WallPlan{}, &UserError{
				Msg:  "cannot probe wall support on " + h.Name,
				Hint: fmt.Sprintf("%s host add %s, or %s host set %s floor=process", brand.Name, ShellWord(h.Name), brand.Name, ShellWord(h.Name)),
				Code: "wall_probe_failed",
				Kind: KindFailed,
			}
		}
		floor, err = probe()
		if err != nil {
			return WallPlan{}, err
		}
		unpinnedNotice = formatUnpinnedNotice(h.Name, floor)
	}

	shared := IsSharedHost(h)
	minLevel := floor
	if shared && minLevel < api.WallGVisor {
		minLevel = api.WallGVisor
	}

	plan := WallPlan{
		Floor:          floor.String(),
		UnpinnedNotice: unpinnedNotice,
	}

	var target api.WallLevel
	if hasExplicit {
		target = explicitLevel
	} else {
		target = floor
		if hasCfg {
			switch {
			case cfgLevel > target:
				target = cfgLevel
			case cfgLevel < floor:
				plan.RaisedNotice = fmt.Sprintf("sandbox.wall = %q in %s is below %s's floor %s; using %s", cfgLevel, cfgSource, h.Name, floor, floor)
			}
		}
	}

	needsDowngrade := target < minLevel || target == api.WallNone
	if needsDowngrade {
		if !downgrade {
			return WallPlan{}, wallFloorRefused(h.Name, shared, floor, minLevel, target)
		}
		from := minLevel.String()
		if minLevel == api.WallNone {
			from = "default"
		}
		plan.Level = target.String()
		plan.Downgraded = true
		plan.DowngradedFrom = from
		return plan, nil
	}

	plan.Level = target.String()
	return plan, nil
}

func resolveConfigWall(s Settings, h Host) (lvl api.WallLevel, source string, has bool, err error) {
	if raw := strings.ToLower(strings.TrimSpace(s.Sandbox.Wall)); raw != "" && raw != WallAuto {
		l, perr := api.ParseLevel(raw)
		if perr != nil {
			return api.WallNone, "", false, &UserError{
				Msg:  fmt.Sprintf("sandbox.wall in config.toml must be \"auto\", \"none\", \"process\", \"gvisor\" or \"microvm\", not %q", s.Sandbox.Wall),
				Hint: brand.Name + " config check",
				Code: "bad_value",
				Kind: KindUsage,
			}
		}
		lvl, source, has = l, "config.toml", true
	}
	if h.Sandbox != nil {
		if raw := strings.ToLower(strings.TrimSpace(h.Sandbox.Wall)); raw != "" && raw != WallAuto {
			l, perr := api.ParseLevel(raw)
			if perr != nil {
				return api.WallNone, "", false, &UserError{
					Msg:  fmt.Sprintf("host %s sandbox.wall in hosts.toml must be \"auto\", \"none\", \"process\", \"gvisor\" or \"microvm\", not %q", h.Name, h.Sandbox.Wall),
					Hint: brand.Name + " config check",
					Code: "bad_value",
					Kind: KindUsage,
				}
			}
			// Layers can raise the level, never lower a stronger layer.
			if !has || l > lvl {
				lvl, source, has = l, "hosts.toml", true
			}
		}
	}
	return lvl, source, has, nil
}

func formatUnpinnedNotice(hostName string, floor api.WallLevel) string {
	q := ShellWord(hostName)
	if floor > api.WallNone {
		return fmt.Sprintf("%s has no wall floor yet; using %s without pinning. Try: %s host add %s (or %s host set %s floor=%s)",
			hostName, floor, brand.Name, q, brand.Name, q, floor)
	}
	return fmt.Sprintf("%s has no wall floor yet. Try: %s host add %s (or %s host set %s floor=none)",
		hostName, brand.Name, q, brand.Name, q)
}

func wallFloorRefused(hostName string, shared bool, floor, minLevel, want api.WallLevel) *UserError {
	q := ShellWord(hostName)
	if shared && want < api.WallGVisor {
		msg := fmt.Sprintf("%s is a shared host, which runs sessions at %s or stronger, and %s is weaker", hostName, minLevel, want)
		if want == api.WallNone && floor == api.WallNone {
			msg = fmt.Sprintf("%s is a shared host and can run only wall %q; running without a sandbox needs --downgrade", hostName, api.LevelNone)
		}
		return &UserError{
			Msg:  msg,
			Hint: fmt.Sprintf("%s new %s --wall %s --downgrade (records a downgrade)", brand.Name, q, want),
			Code: "wall_floor",
			Kind: KindRefused,
		}
	}
	if want == api.WallNone && floor == api.WallNone {
		return &UserError{
			Msg:  fmt.Sprintf("%s can run only wall %q; running without a sandbox needs --downgrade", hostName, api.LevelNone),
			Hint: fmt.Sprintf("%s new %s --wall none --downgrade (records a downgrade)", brand.Name, q),
			Code: "wall_floor",
			Kind: KindRefused,
		}
	}
	hint := fmt.Sprintf("%s new %s --wall %s --downgrade (records a downgrade)", brand.Name, q, want)
	if want != api.WallNone {
		hint += fmt.Sprintf(", or %s host set %s floor=%s", brand.Name, q, want)
	}
	return &UserError{
		Msg:  fmt.Sprintf("%s runs sessions at %s or stronger, and %s is weaker", hostName, floor, want),
		Hint: hint,
		Code: "wall_floor",
		Kind: KindRefused,
	}
}

// DowngradeForNone returns the WallFloor and DowngradedFrom metadata for a
// command that intentionally starts an unwalled ("none") session on host h
// without requiring --downgrade, such as `agents install` or `agents login`
// (CLI spec 12, isolation spec Q97).
func DowngradeForNone(h Host, probedFloor api.WallLevel) (floor, downgradedFrom string, err error) {
	f := probedFloor
	if raw := strings.TrimSpace(h.WallFloor); raw != "" {
		parsed, perr := api.ParseLevel(raw)
		if perr != nil {
			return "", "", &UserError{
				Msg:  fmt.Sprintf("host %s has invalid wall_floor %q", h.Name, h.WallFloor),
				Hint: fmt.Sprintf("%s config check, or %s host set %s floor=process", brand.Name, brand.Name, ShellWord(h.Name)),
				Code: "bad_value",
				Kind: KindUsage,
			}
		}
		f = parsed
	}
	floor = f.String()
	minLevel := f
	if IsSharedHost(h) && minLevel < api.WallGVisor {
		minLevel = api.WallGVisor
	}
	if minLevel == api.WallNone {
		downgradedFrom = "default"
	} else {
		downgradedFrom = minLevel.String()
	}
	return floor, downgradedFrom, nil
}

// ProbeConnWallFloor queries conn for the host's currently available wall
// level name ("none", "process", "gvisor" or "microvm"). Connections without
// the "sandbox" feature report api.LevelNone.
func ProbeConnWallFloor(ctx context.Context, conn *Conn) (string, error) {
	if conn == nil || !conn.HasFeature("sandbox") {
		return api.LevelNone, nil
	}
	p, err := conn.CapProbe(ctx, "")
	if err != nil {
		return api.LevelNone, err
	}
	nowName, _ := api.LevelsFor(p, api.RuntimeStatus{})
	if strings.TrimSpace(nowName) == "" {
		return api.LevelNone, nil
	}
	lvl, err := api.ParseLevel(nowName)
	if err != nil {
		return api.LevelNone, fmt.Errorf("parse probed wall floor %q: %w", nowName, err)
	}
	return lvl.String(), nil
}

// ResolveWallByName resolves the wall level for a new session using a
// string-level probe callback.
func ResolveWallByName(h Host, s Settings, flagWall string, downgrade bool, probe func() (string, error)) (WallPlan, error) {
	var wp func() (api.WallLevel, error)
	if probe != nil {
		wp = func() (api.WallLevel, error) {
			name, err := probe()
			if err != nil {
				return api.WallNone, err
			}
			if strings.TrimSpace(name) == "" {
				return api.WallNone, nil
			}
			lvl, err := api.ParseLevel(name)
			if err != nil {
				return api.WallNone, fmt.Errorf("parse probed wall level %q: %w", name, err)
			}
			return lvl, nil
		}
	}
	return ResolveWall(h, s, flagWall, downgrade, wp)
}

// DowngradeForNoneName returns WallFloor and DowngradedFrom for an
// intentionally unwalled session using a string probed floor name.
func DowngradeForNoneName(h Host, probedFloor string) (floor, downgradedFrom string, err error) {
	lvl := api.WallNone
	if trimmed := strings.TrimSpace(probedFloor); trimmed != "" {
		parsed, perr := api.ParseLevel(trimmed)
		if perr != nil {
			return "", "", fmt.Errorf("parse probed wall floor %q: %w", probedFloor, perr)
		}
		lvl = parsed
	}
	return DowngradeForNone(h, lvl)
}

// WallDowngradeLosses returns human descriptions of what is lost when running
// below floor (for the launcher downgrade confirmation sheet, isolation spec 9.4).
func WallDowngradeLosses(from, to string) []string {
	var out []string
	switch strings.ToLower(strings.TrimSpace(to)) {
	case api.LevelNone:
		out = append(out,
			"No sandbox wall: the agent runs directly on the host with your user's permissions.",
			"No filesystem mount boundary: your home folder and SSH keys are readable.",
			"No network egress policy or secret gateway isolation.",
		)
	case api.LevelProcess:
		out = append(out,
			"Runs on the host kernel with bubblewrap namespaces instead of "+from+".",
			"Shares the host kernel rather than an isolated user-space or microVM kernel.",
		)
	case api.LevelGVisor:
		out = append(out,
			"Runs under gVisor user-space kernel instead of a hardware microVM.",
		)
	}
	out = append(out, "The downgrade is recorded in the manifest, marked with !, and fires a wall_downgraded alert.")
	return out
}
