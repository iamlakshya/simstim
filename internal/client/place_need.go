package client

import (
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// NeedSpec holds parsed `--need` requirements for `new auto` (isolation spec 8.4).
type NeedSpec struct {
	Arch        string
	Features    []string
	AllowShared bool
}

// ParseNeedFlag parses `--need` values (repeatable or comma-separated) such as
// `arch=arm64,gpu` or `tier=shared` (isolation spec 8.4).
func ParseNeedFlag(values []string) (NeedSpec, error) {
	var spec NeedSpec
	seenFeat := map[string]bool{}
	for _, raw := range values {
		for _, part := range strings.Split(raw, ",") {
			item := strings.TrimSpace(part)
			if item == "" {
				continue
			}
			if err := applyNeedItem(&spec, seenFeat, item); err != nil {
				return NeedSpec{}, err
			}
		}
	}
	return spec, nil
}

func applyNeedItem(spec *NeedSpec, seenFeat map[string]bool, item string) error {
	if k, v, ok := strings.Cut(item, "="); ok {
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.ToLower(strings.TrimSpace(v))
		if val == "" {
			return &UserError{
				Msg:  fmt.Sprintf("--need %q is missing a value after =", item),
				Hint: "Pass requirements such as --need gpu, --need arch=arm64 or --need tier=shared.",
				Code: "bad_value",
				Kind: KindUsage,
			}
		}
		switch key {
		case "arch":
			spec.Arch = val
		case "tier":
			if val != "shared" {
				return &UserError{
					Msg:  fmt.Sprintf("--need tier=%s is not valid", val),
					Hint: "Pass --need tier=shared to include shared hosts in the pool.",
					Code: "bad_value",
					Kind: KindUsage,
				}
			}
			spec.AllowShared = true
		default:
			return &UserError{
				Msg:  fmt.Sprintf("--need %q has unknown key %q", item, key),
				Hint: "Use arch=<arch>, tier=shared, or a host feature name such as gpu.",
				Code: "bad_value",
				Kind: KindUsage,
			}
		}
		return nil
	}
	if strings.ContainsAny(item, " \t\r\n") {
		return &UserError{
			Msg:  fmt.Sprintf("--need %q cannot contain whitespace", item),
			Hint: "Separate multiple requirements with commas, such as --need gpu,arch=arm64.",
			Code: "bad_value",
			Kind: KindUsage,
		}
	}
	if !seenFeat[item] {
		seenFeat[item] = true
		spec.Features = append(spec.Features, item)
	}
	return nil
}

// ResolveAutoMinLevel computes the minimum sandbox level for `new auto`
// (isolation spec 14.10.5, question 5). `auto` never picks `process` or `none`;
// its default minimum is `microvm`, and `gvisor` is the weakest level it takes.
func ResolveAutoMinLevel(s Settings, flagWall string) (string, error) {
	w := strings.ToLower(strings.TrimSpace(flagWall))
	if w != "" && w != WallAuto {
		switch w {
		case api.LevelMicroVM, api.LevelGVisor:
			return w, nil
		case api.LevelProcess, api.LevelNone, "plain":
			return "", &UserError{
				Msg:  fmt.Sprintf("new auto cannot use wall level %q; gvisor is the weakest level auto accepts", w),
				Hint: fmt.Sprintf("Name a host directly (%s new <host> --wall %s), or use --wall gvisor or --wall microvm.", brand.Name, w),
				Code: "wall_floor",
				Kind: KindRefused,
			}
		default:
			return "", &UserError{
				Msg:  fmt.Sprintf("--wall: unknown wall level %q", flagWall),
				Hint: "Pass microvm or gvisor with new auto (or auto for microvm).",
				Code: "bad_value",
				Kind: KindUsage,
			}
		}
	}
	switch strings.ToLower(strings.TrimSpace(s.Sandbox.Wall)) {
	case api.LevelGVisor, api.LevelProcess, api.LevelNone:
		// Question 5: auto never picks process or none; gvisor is the weakest level.
		return api.LevelGVisor, nil
	default:
		return api.LevelMicroVM, nil
	}
}

// ResolveAutoStartWall returns the flagWall value to pass to ResolveWall once
// automatic placement has chosen candidate c.
//
// With `new auto`, `run --host auto` and the launcher's `Host: auto`, `--wall
// gvisor` states the weakest acceptable wall level rather than requesting a
// downgrade on a stronger host, and a `runtime-missing` candidate may report a
// weaker pre-install Facts.Level before runtime delivery runs. Returning
// WallAuto when the host's floor or live probe already satisfies minLevel
// prevents spurious wall_floor refusals while still enforcing minLevel when
// the host's saved floor is weaker.
func ResolveAutoStartWall(c Candidate, baseNeed api.Need) string {
	minLvl := strings.ToLower(strings.TrimSpace(c.Need.MinLevel))
	if minLvl == "" {
		minLvl = strings.ToLower(strings.TrimSpace(baseNeed.MinLevel))
	}
	if minLvl == "" {
		minLvl = api.LevelMicroVM
	}
	floor := strings.ToLower(strings.TrimSpace(c.Host.WallFloor))
	if floor != "" && levelOrder(floor) > levelOrder(minLvl) {
		minLvl = floor
	}
	if minLvl == api.LevelMicroVM {
		return api.LevelMicroVM
	}
	if floor != "" && levelOrder(floor) < levelOrder(minLvl) {
		return minLvl
	}
	return WallAuto
}
