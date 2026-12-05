package host

import (
	"context"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/gvisor"
)

// probeGVisorWall checks whether this host can run upstream runsc gVisor walls.
// Tests replace it.
var probeGVisorWall = func(ctx context.Context) wall.Probe {
	return gvisor.Driver{}.Probe(ctx)
}

func newGVisorWalled(ctx context.Context, a NewArgs) (*SessionInfo, error) {
	pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	p := probeGVisorWall(pctx)
	cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !p.OK {
		code := p.Code
		if code == "" {
			code = "wall_unavailable"
		}
		fix := p.Fix
		if fix == "" {
			fix = brand.HostBinary + " wall install gvisor"
		}
		return nil, UserError(code, p.Reason, fix)
	}
	return newSandboxedWalled(ctx, a, "gvisor", gvisor.DriverName, p.Version)
}
