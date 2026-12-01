package supervisor

import (
	"context"
	"net"
	"slices"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall/gvisor"
)

// gvisorSandbox adapts *gvisor.Sandbox (which returns wall.Exit) to the
// supervisor's Sandbox contract and exposes runsc's captured stderr.
type gvisorSandbox struct {
	inner *gvisor.Sandbox
}

func (g *gvisorSandbox) Start(ctx context.Context) (net.Conn, error) { return g.inner.Start(ctx) }
func (g *gvisorSandbox) Stop(ctx context.Context, grace time.Duration) error {
	return g.inner.Stop(ctx, grace)
}
func (g *gvisorSandbox) Kill() error    { return g.inner.Kill() }
func (g *gvisorSandbox) Destroy() error { return g.inner.Destroy() }
func (g *gvisorSandbox) Stderr() string { return g.inner.Stderr() }
func (g *gvisorSandbox) Freeze(ctx context.Context) error {
	return g.inner.Freeze(ctx)
}
func (g *gvisorSandbox) Thaw() error { return g.inner.Thaw() }
func (g *gvisorSandbox) Wait() Exit  { return g.inner.Wait() }

func gvisorSpecFromCommon(id, helperExe string, common wallCommonSpec) gvisor.Spec {
	extraRO := make([]gvisor.Mount, 0, len(common.extraRO))
	for _, wm := range common.extraRO {
		extraRO = append(extraRO, gvisor.Mount{Source: wm.Source, Dest: wm.Dest, ReadOnly: true})
	}
	extraRW := make([]gvisor.Mount, 0, len(common.extraRW))
	for _, wm := range common.extraRW {
		extraRW = append(extraRW, gvisor.Mount{Source: wm.Source, Dest: wm.Dest, ReadOnly: false})
	}
	extraEnv := append(slices.Clone(common.extraEnv), brand.Env("GUEST_ISOLATED_PIDNS")+"=1")
	return gvisor.Spec{
		SessionID:      id,
		SessionDir:     paths.SessionDir(id),
		HelperExe:      helperExe,
		Rootfs:         common.rootfsDir,
		WorkspaceHost:  common.workspaceHost,
		WorkspaceGuest: common.workspaceGuest,
		GuestHome:      common.guestHome,
		StateHost:      common.stateHost,
		StateDirs:      common.stateDirs,
		CacheHost:      common.cacheHost,
		CacheDirs:      common.cacheDirs,
		KeepHost:       common.keepHost,
		KeepFiles:      common.keepFiles,
		SeedStageHost:  common.seedStageHost,
		ExtraRO:        extraRO,
		ExtraRW:        extraRW,
		GuestPATH:      common.guestPATH,
		ExtraEnv:       extraEnv,
	}
}

// NewGVisorSandbox builds an upstream-runsc gVisor-wall Sandbox from m backed
// by the session's verified read-only unpacked image rootfs (decision 0061).
func NewGVisorSandbox(id, helperExe string, m *host.Manifest) Sandbox {
	common, err := buildWallCommonSpec(id, m)
	if err != nil {
		return &failingSandbox{err: err}
	}
	return &gvisorSandbox{
		inner: gvisor.NewSandbox(gvisorSpecFromCommon(id, helperExe, common)),
	}
}
