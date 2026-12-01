package gvisor

import (
	"fmt"
	"path/filepath"

	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/guestenv"
	"github.com/iamlakshya/simstim/internal/wall/procrun"
)

const savedSpecName = "gvisor-wall.json"

func prepareDriver(wspec wall.Spec) (wall.Sandbox, error) {
	prep, err := guestenv.PrepareSessionDirs("gvisor wall", wspec)
	if err != nil {
		return nil, err
	}
	gs := Spec{
		SessionID:      wspec.ID,
		SessionDir:     wspec.SessionDir,
		HelperExe:      wspec.Helper,
		Rootfs:         prep.Rootfs,
		WorkspaceHost:  prep.WorkspaceHost,
		WorkspaceGuest: prep.WorkspaceGuest,
		StateHost:      prep.StateHost,
		StateDirs:      wspec.StateDirs,
		CacheHost:      prep.CacheHost,
		CacheDirs:      wspec.CacheDirs,
		ExtraRO:        toGVisorMounts(prep.ExtraRO),
		ExtraRW:        toGVisorMounts(prep.ExtraRW),
	}
	bundleDir := filepath.Join(wspec.SessionDir, "bundle")
	if _, err := BuildBundlePlan(bundleDir, gs); err != nil {
		return nil, err
	}
	if err := wall.WriteJSONAtomic(filepath.Join(wspec.SessionDir, savedSpecName), gs, 0o600); err != nil {
		return nil, fmt.Errorf("save gvisor wall spec: %w", err)
	}
	return NewSandbox(gs), nil
}

func openDriver(sessionDir string) (wall.Sandbox, error) {
	var gs Spec
	if err := procrun.ReadJSON(sessionDir, savedSpecName, &gs); err != nil {
		return nil, err
	}
	if gs.SessionDir == "" {
		gs.SessionDir = sessionDir
	}
	return NewSandbox(gs), nil
}

func toGVisorMounts(in []guestenv.PreparedMount) []Mount {
	if len(in) == 0 {
		return nil
	}
	out := make([]Mount, len(in))
	for i, m := range in {
		out[i] = Mount{Source: m.Source, Dest: m.Dest, ReadOnly: m.ReadOnly}
	}
	return out
}
