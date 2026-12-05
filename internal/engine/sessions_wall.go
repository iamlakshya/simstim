package engine

import (
	"context"
	"errors"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

// DowngradePrompt carries the details needed by an interactive UI (such as the
// launcher's downgrade confirmation sheet) when ReturnQuestions is set and the
// requested wall level falls below the host's floor.
type DowngradePrompt struct {
	Host   string
	Floor  string
	From   string
	Want   string
	Shared bool
}

func resolveWallWithMemoProbe(
	ctx context.Context,
	conn SessionConn,
	h client.Host,
	settings client.Settings,
	flagWall string,
	downgrade bool,
	returnPrompt bool,
	probeOverride func(context.Context) (string, error),
) (client.WallPlan, *DowngradePrompt, error) {
	var probed bool
	var probedLvl string
	var probedErr error
	probe := func() (string, error) {
		if !probed {
			probedLvl, probedErr = probeSessionWallFloor(ctx, conn, probeOverride)
			probed = true
		}
		return probedLvl, probedErr
	}
	plan, err := client.ResolveWallByName(h, settings, flagWall, downgrade, probe)
	if err != nil && returnPrompt {
		var ue *client.UserError
		if errors.As(err, &ue) && ue.Code == "wall_floor" {
			if dp, derr := client.ResolveWallByName(h, settings, flagWall, true, probe); derr == nil {
				return client.WallPlan{}, &DowngradePrompt{
					Host:   h.Name,
					Floor:  dp.Floor,
					From:   dp.DowngradedFrom,
					Want:   dp.Level,
					Shared: client.IsSharedHost(h),
				}, nil
			}
		}
	}
	return plan, nil, err
}

func probeSessionWallFloor(ctx context.Context, conn SessionConn, override func(context.Context) (string, error)) (string, error) {
	if override != nil {
		return override(ctx)
	}
	if wp, ok := connCap[capWallProber](conn); ok {
		if !wp.HasFeature("sandbox") {
			return api.LevelNone, nil
		}
		p, err := wp.CapProbe(ctx, "")
		if err != nil {
			return api.LevelNone, err
		}
		nowName, _ := api.LevelsFor(p, api.RuntimeStatus{})
		if nowName == "" {
			return api.LevelNone, nil
		}
		return nowName, nil
	}
	return api.LevelProcess, nil
}

func emitWallNoticeSteps(obs Observer, plan client.WallPlan) {
	if plan.UnpinnedNotice != "" {
		emitNoteStep(obs, "session.wall_unpinned", "wall_unpinned", plan.UnpinnedNotice)
	}
	if plan.RaisedNotice != "" {
		emitNoteStep(obs, "session.wall_raised", "wall_raised", plan.RaisedNotice)
	}
}
