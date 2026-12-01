package process

import (
	"fmt"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/guestenv"
	"github.com/iamlakshya/simstim/internal/wall/procrun"
)

const savedSpecName = "process-wall.json"

func prepareDriver(wspec wall.Spec) (wall.Sandbox, error) {
	prep, err := guestenv.PrepareSessionDirs("process wall", wspec)
	if err != nil {
		return nil, err
	}
	ps := Spec{
		SessionID:      wspec.ID,
		HelperExe:      wspec.Helper,
		Rootfs:         prep.Rootfs,
		WorkspaceHost:  prep.WorkspaceHost,
		WorkspaceGuest: prep.WorkspaceGuest,
		StateHost:      prep.StateHost,
		StateDirs:      wspec.StateDirs,
		CacheHost:      prep.CacheHost,
		CacheDirs:      wspec.CacheDirs,
		ExtraRO:        toProcessMounts(prep.ExtraRO),
		ExtraRW:        toProcessMounts(prep.ExtraRW),
	}
	if _, err := BuildPlan(ps); err != nil {
		return nil, err
	}
	if err := procrun.WriteJSONAtomic(wspec.SessionDir, savedSpecName, ps, 0o600); err != nil {
		return nil, fmt.Errorf("save process wall spec: %w", err)
	}
	return NewSandbox(ps), nil
}

func openDriver(sessionDir string) (wall.Sandbox, error) {
	var ps Spec
	if err := procrun.ReadJSON(sessionDir, savedSpecName, &ps); err != nil {
		return nil, err
	}
	return NewSandbox(ps), nil
}

func toProcessMounts(in []guestenv.PreparedMount) []Mount {
	if len(in) == 0 {
		return nil
	}
	out := make([]Mount, len(in))
	for i, m := range in {
		out[i] = Mount{Source: m.Source, Dest: m.Dest, ReadOnly: m.ReadOnly}
	}
	return out
}

func (s Spec) guestHome() string {
	if s.GuestHome != "" {
		return s.GuestHome
	}
	return GuestHome
}

func validateGuestPaths(spec Spec) error {
	home, err := api.CheckGuestHomePath(spec.GuestHome)
	if err != nil {
		return fmt.Errorf("process wall: %w", err)
	}
	if _, err := api.CheckGuestWorkspacePath(spec.WorkspaceGuest, home); err != nil {
		return fmt.Errorf("process wall: %w", err)
	}
	return nil
}
