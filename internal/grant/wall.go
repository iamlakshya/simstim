package grant

import (
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
)

type wallTrack struct {
	configWall    string
	configWallSrc string
	sessionWall   string
}

func resolveWallLevel(p *api.Policy, configWall, configWallSrc, sessionWall string, lockedVals map[string]string, opts MergeOptions) error {
	if lockedWall, locked := lockedVals["sandbox.wall"]; locked && lockedWall != "" {
		if opts.Floor != "" && !opts.Downgrade && wallRank(lockedWall) < wallRank(opts.Floor) {
			return newLockedValueError(p.LockedKeys["sandbox.wall"], "sandbox.wall", lockedWall, opts.Floor)
		}
		p.Sandbox.Wall = lockedWall
		p.ValueSources["sandbox.wall"] = "lock:" + p.LockedKeys["sandbox.wall"]
		return nil
	}
	if sessionWall != "" && sessionWall != "auto" {
		if opts.Downgrade || wallRank(sessionWall) >= wallRank(opts.Floor) {
			p.Sandbox.Wall = sessionWall
			p.ValueSources["sandbox.wall"] = "session"
			return nil
		}
	}
	floorRank := wallRank(opts.Floor)
	cfgRank := wallRank(configWall)
	switch {
	case configWall != "" && opts.Floor != "" && cfgRank < floorRank:
		p.Sandbox.Wall = opts.Floor
		p.ValueSources["sandbox.wall"] = "host-floor"
		p.WallNotice = fmt.Sprintf("wall %s from %s is below the host's floor %s; using %s", configWall, configWallSrc, opts.Floor, opts.Floor)
	case configWall != "" && cfgRank >= floorRank:
		p.Sandbox.Wall = configWall
		if configWallSrc != "" {
			p.ValueSources["sandbox.wall"] = configWallSrc
		}
	case opts.Floor != "":
		p.Sandbox.Wall = opts.Floor
		p.ValueSources["sandbox.wall"] = "host-floor"
	}
	return nil
}

func wallRank(level string) int {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "none":
		return 1
	case "process":
		return 2
	case "gvisor":
		return 3
	case "microvm":
		return 4
	default:
		return 0
	}
}
