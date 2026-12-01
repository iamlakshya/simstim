package supervisor

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/process"
)

// processSandbox adapts *process.Sandbox (which returns wall.Exit) to the
// supervisor's Sandbox contract and exposes bubblewrap's captured stderr.
type processSandbox struct {
	inner *process.Sandbox
}

func (p *processSandbox) Start(ctx context.Context) (net.Conn, error) { return p.inner.Start(ctx) }
func (p *processSandbox) Stop(ctx context.Context, g time.Duration) error {
	return p.inner.Stop(ctx, g)
}
func (p *processSandbox) Kill() error    { return p.inner.Kill() }
func (p *processSandbox) Destroy() error { return p.inner.Destroy() }
func (p *processSandbox) Stderr() string { return p.inner.Stderr() }
func (p *processSandbox) Freeze(ctx context.Context) error {
	return p.inner.Freeze(ctx)
}
func (p *processSandbox) Thaw() error { return p.inner.Thaw() }
func (p *processSandbox) Wait() Exit  { return p.inner.Wait() }

// failingSandbox fails closed on Start when a manifest's pinned image rootfs
// cannot be resolved or verified.
type failingSandbox struct {
	err error
}

func (f *failingSandbox) Start(context.Context) (net.Conn, error) { return nil, f.err }
func (*failingSandbox) Stop(context.Context, time.Duration) error { return nil }
func (*failingSandbox) Kill() error                               { return nil }
func (*failingSandbox) Destroy() error                            { return nil }
func (*failingSandbox) Stderr() string                            { return "" }
func (f *failingSandbox) Wait() Exit                              { return Exit{Code: 1, Err: f.err} }

// wallCommonSpec holds the manifest-derived rootfs, workspace, persistence,
// mount and env settings shared by the process and gVisor wall constructors.
type wallCommonSpec struct {
	rootfsDir      string
	workspaceHost  string
	workspaceGuest string
	guestHome      string
	stateHost      string
	stateDirs      []string
	cacheHost      string
	cacheDirs      []string
	keepHost       string
	keepFiles      []string
	seedStageHost  string
	extraRO        []host.WallMount
	extraRW        []host.WallMount
	guestPATH      string
	extraEnv       []string
	shareNet       bool
}

func buildWallCommonSpec(id string, m *host.Manifest) (wallCommonSpec, error) {
	rootfsDir, err := host.ResolveWallRootfs(m)
	if err != nil {
		return wallCommonSpec{}, err
	}
	return assembleWallCommonSpec(id, rootfsDir, m), nil
}

func assembleWallCommonSpec(id, rootfsDir string, m *host.Manifest) wallCommonSpec {
	common := wallCommonSpec{
		rootfsDir:      rootfsDir,
		workspaceHost:  m.Cwd,
		workspaceGuest: wall.WorkspaceGuestPath(m.Cwd),
		guestHome:      m.GuestHome(),
		stateHost:      paths.SessionStateDir(id),
		cacheHost:      paths.SessionCachesDir(id),
		guestPATH:      envPath(m.Env),
	}
	if m.Wall != nil {
		if m.Wall.WorkspaceHost != "" {
			common.workspaceHost = m.Wall.WorkspaceHost
		}
		if m.Wall.WorkspaceGuest != "" {
			common.workspaceGuest = m.Wall.WorkspaceGuest
		}
		common.stateDirs = append([]string(nil), m.Wall.StateDirs...)
		common.cacheDirs = append([]string(nil), m.Wall.CacheDirs...)
		common.keepFiles = append([]string(nil), m.Wall.Keep...)
		common.extraRO = append([]host.WallMount(nil), m.Wall.ExtraRO...)
		common.extraRW = append([]host.WallMount(nil), m.Wall.ExtraRW...)
		common.shareNet = m.Wall.ShareNet
	}
	if !common.shareNet {
		common.extraEnv = append(common.extraEnv, brand.Env("GUEST_PROXY")+"=1")
	}
	if len(common.keepFiles) > 0 {
		common.keepHost = filepath.Join(common.stateHost, "_keep")
	}
	if host.HasGuestSeedStage(id) {
		common.seedStageHost = host.GuestSeedStageDir(id)
	}
	return common
}

func processSpecFromCommon(id, helperExe string, common wallCommonSpec) process.Spec {
	extraRO := make([]process.Mount, 0, len(common.extraRO))
	for _, wm := range common.extraRO {
		extraRO = append(extraRO, process.Mount{Source: wm.Source, Dest: wm.Dest, ReadOnly: true})
	}
	extraRW := make([]process.Mount, 0, len(common.extraRW))
	for _, wm := range common.extraRW {
		extraRW = append(extraRW, process.Mount{Source: wm.Source, Dest: wm.Dest, ReadOnly: false})
	}
	return process.Spec{
		SessionID:      id,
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
		ExtraEnv:       common.extraEnv,
		ShareNet:       common.shareNet,
	}
}

// NewProcessSandbox builds a bubblewrap process-wall Sandbox from m backed by
// the session's verified read-only unpacked image rootfs (decision 0061).
func NewProcessSandbox(id, helperExe string, m *host.Manifest) Sandbox {
	common, err := buildWallCommonSpec(id, m)
	if err != nil {
		return &failingSandbox{err: err}
	}
	return &processSandbox{
		inner: process.NewSandbox(processSpecFromCommon(id, helperExe, common)),
	}
}

func envPath(env []string) string {
	for _, kv := range env {
		if val, ok := strings.CutPrefix(kv, "PATH="); ok {
			return val
		}
	}
	return ""
}
