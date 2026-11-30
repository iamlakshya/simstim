package supervisor

import (
	"context"
	"net"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall/gvisor"
	"github.com/iamlakshya/simstim/internal/wall/process"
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
func (g *gvisorSandbox) Wait() Exit {
	ex := g.inner.Wait()
	return Exit{Code: ex.Code, Signal: ex.Signal, Err: ex.Err}
}

// NewGVisorSandbox builds an upstream-runsc gVisor-wall Sandbox from m backed
// by the session's verified read-only unpacked image rootfs (decision 0061).
func NewGVisorSandbox(id, helperExe string, m *host.Manifest) Sandbox {
	rootfsDir, err := host.ResolveWallRootfs(m)
	if err != nil {
		return &failingSandbox{err: err}
	}
	wsHost := m.Cwd
	wsGuest := process.WorkspaceGuestPath(wsHost)
	var stateDirs, cacheDirs []string
	var extraRO, extraRW []gvisor.Mount
	if m.Wall != nil {
		if m.Wall.WorkspaceHost != "" {
			wsHost = m.Wall.WorkspaceHost
		}
		if m.Wall.WorkspaceGuest != "" {
			wsGuest = m.Wall.WorkspaceGuest
		}
		stateDirs = append([]string(nil), m.Wall.StateDirs...)
		cacheDirs = append([]string(nil), m.Wall.CacheDirs...)
		for _, wm := range m.Wall.ExtraRO {
			extraRO = append(extraRO, gvisor.Mount{Source: wm.Source, Dest: wm.Dest, ReadOnly: true})
		}
		for _, wm := range m.Wall.ExtraRW {
			extraRW = append(extraRW, gvisor.Mount{Source: wm.Source, Dest: wm.Dest, ReadOnly: false})
		}
	}
	var seedStageHost string
	if host.HasGuestSeedStage(id) {
		seedStageHost = host.GuestSeedStageDir(id)
	}
	return &gvisorSandbox{
		inner: gvisor.NewSandbox(gvisor.Spec{
			SessionID:      id,
			SessionDir:     paths.SessionDir(id),
			HelperExe:      helperExe,
			Rootfs:         rootfsDir,
			WorkspaceHost:  wsHost,
			WorkspaceGuest: wsGuest,
			GuestHome:      m.GuestHome(),
			StateHost:      paths.SessionStateDir(id),
			StateDirs:      stateDirs,
			CacheHost:      paths.SessionCachesDir(id),
			CacheDirs:      cacheDirs,
			SeedStageHost:  seedStageHost,
			ExtraRO:        extraRO,
			ExtraRW:        extraRW,
			GuestPATH:      envPath(m.Env),
			ExtraEnv: []string{
				brand.Env("GUEST_PROXY") + "=1",
				brand.Env("GUEST_ISOLATED_PIDNS") + "=1",
			},
		}),
	}
}
