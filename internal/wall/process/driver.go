package process

import (
	"fmt"
	"path/filepath"

	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/guestenv"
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
		ExtraRO:        prep.ExtraRO,
		ExtraRW:        prep.ExtraRW,
	}
	if _, err := BuildPlan(ps); err != nil {
		return nil, err
	}
	if err := wall.WriteJSONAtomic(filepath.Join(wspec.SessionDir, savedSpecName), ps, 0o600); err != nil {
		return nil, fmt.Errorf("save process wall spec: %w", err)
	}
	return NewSandbox(ps), nil
}

func openDriver(sessionDir string) (wall.Sandbox, error) {
	var ps Spec
	if err := wall.ReadJSON(sessionDir, savedSpecName, &ps); err != nil {
		return nil, err
	}
	return NewSandbox(ps), nil
}

func (s Spec) guestHome() string {
	if s.GuestHome != "" {
		return s.GuestHome
	}
	return GuestHome
}
