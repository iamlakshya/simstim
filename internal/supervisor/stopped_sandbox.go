package supervisor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/firecracker"
	"github.com/iamlakshya/simstim/internal/wall/gvisor"
	"github.com/iamlakshya/simstim/internal/wall/nitro"
	"github.com/iamlakshya/simstim/internal/wall/process"
)

// BundleSandboxFactory overrides how stopped walled operations (pull-bundle and
// stopped SFTP) construct a temporary sandbox for a stopped walled session. Nil
// uses the session's recorded wall driver. Tests set this to inject an
// in-process sandbox.
var BundleSandboxFactory func(m *host.Manifest, tmpDir string) (Sandbox, error)

type stoppedSandbox struct {
	primary *host.Manifest
	sb      Sandbox
	link    *link.Session
	tmpDir  string
	unlock  func()
}

func (ss *stoppedSandbox) Close() {
	if ss == nil {
		return
	}
	if ss.link != nil {
		_ = ss.link.Close()
	}
	if ss.sb != nil {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = ss.sb.Stop(stopCtx, 2*time.Second)
		stopCancel()
		_ = ss.sb.Wait()
		_ = ss.sb.Destroy()
	}
	if ss.tmpDir != "" {
		_ = os.RemoveAll(ss.tmpDir)
	}
	if ss.unlock != nil {
		ss.unlock()
	}
}

func sandboxRootID(m *host.Manifest) string {
	if m == nil {
		return ""
	}
	if m.SandboxOf != "" {
		return m.SandboxOf
	}
	return m.ID
}

func isWalledSandboxManifest(m *host.Manifest) bool {
	if m == nil || m.Wall == nil {
		return false
	}
	if m.Wall.Driver == api.LevelNone {
		return false
	}
	if m.Wall.Driver == "" && (m.Wall.Level == "" || m.Wall.Level == api.LevelNone) {
		return false
	}
	return true
}

// openStoppedSandbox locks the primary session for m, reloads its manifest,
// verifies the sandbox is walled, stopped, and has no saved memory snapshot,
// and boots a temporary no-agent, no-network, no-secrets sandbox.
func openStoppedSandbox(m *host.Manifest, tmpPrefix, opDesc string) (*stoppedSandbox, *proto.Error) {
	if m == nil || (!isWalledSandboxManifest(m) && m.SandboxOf == "") {
		return nil, &proto.Error{Code: "bad_request", Message: "session is not walled", Hint: "Connect to an unwalled session directly."}
	}
	rootID := sandboxRootID(m)
	if !api.ValidSessionID(rootID) {
		return nil, &proto.Error{Code: "not_found", Message: "no session " + rootID, Hint: "List sessions with ls."}
	}
	unlock, err := host.LockSessionWait(rootID, 5*time.Second)
	if err != nil {
		return nil, &proto.Error{Code: "busy", Message: err.Error(), Hint: "Wait a moment and try again."}
	}
	primary, err := host.LoadManifest(rootID)
	if err != nil {
		unlock()
		return nil, &proto.Error{Code: "not_found", Message: "no session " + rootID, Hint: "List sessions with ls."}
	}
	if !isWalledSandboxManifest(primary) {
		unlock()
		return nil, &proto.Error{Code: "bad_request", Message: "session is not walled", Hint: "Connect to an unwalled session directly."}
	}
	ss, perr := bootStoppedSandboxLocked(primary, tmpPrefix, opDesc)
	if perr != nil {
		unlock()
		return nil, perr
	}
	ss.unlock = unlock
	return ss, nil
}

// bootStoppedSandboxLocked probes the primary socket, enforces the saved-memory
// guard, and boots a temporary sandbox for primary. Caller holds primary's
// session lock and has validated isWalledSandboxManifest(primary).
func bootStoppedSandboxLocked(primary *host.Manifest, tmpPrefix, opDesc string) (*stoppedSandbox, *proto.Error) {
	probeCtx, probeCancel := context.WithTimeout(context.Background(), time.Second)
	probeConn, derr := (&net.Dialer{Timeout: time.Second}).DialContext(probeCtx, "unix", paths.Socket(primary.ID))
	probeCancel()
	if derr == nil {
		_ = probeConn.Close()
		return nil, &proto.Error{
			Code:    "busy",
			Message: fmt.Sprintf("session %s is already running", primary.Name),
			Hint:    "Run the command again.",
		}
	}
	if isMicroVMDriver(primary.Wall.Driver) && (primary.Wall.MemoryKept || host.HasMemorySnapshot(primary.ID)) {
		return nil, &proto.Error{
			Code:    "memory_kept",
			Message: fmt.Sprintf("session %s has saved memory; cannot %s its stopped disk without waking it", primary.Name, opDesc),
			Hint:    "Resume the session first, or discard saved memory with plain stop before accessing a stopped session.",
		}
	}
	if err := paths.EnsurePrivateDir(paths.RuntimeDir()); err != nil {
		return nil, &proto.Error{Code: "sandbox_boot", Message: "could not prepare runtime dir: " + err.Error(), Hint: "Check host doctor and try again."}
	}
	tmpDir, err := os.MkdirTemp(paths.RuntimeDir(), tmpPrefix)
	if err != nil {
		return nil, &proto.Error{Code: "sandbox_boot", Message: "could not create temp sandbox folder: " + err.Error(), Hint: "Check host doctor and try again."}
	}

	sb, err := buildBundleSandbox(primary, tmpDir)
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		var pe *proto.Error
		if errors.As(err, &pe) && pe != nil {
			return nil, pe
		}
		return nil, &proto.Error{Code: "sandbox_boot", Message: err.Error(), Hint: "Check host doctor and try again."}
	}

	bootTimeout := 20 * time.Second
	if isMicroVMDriver(primary.Wall.Driver) {
		bootTimeout = chv.DefaultBootTimeout
	}
	bootCtx, bootCancel := context.WithTimeout(context.Background(), bootTimeout)
	conn, err := sb.Start(bootCtx)
	bootCancel()
	if err != nil {
		_ = sb.Destroy()
		_ = os.RemoveAll(tmpDir)
		return nil, &proto.Error{Code: "sandbox_boot", Message: "could not start temporary sandbox: " + err.Error(), Hint: "Check host doctor and try again."}
	}

	return &stoppedSandbox{
		primary: primary,
		sb:      sb,
		link:    link.New(conn, link.Supervisor, link.Options{}),
		tmpDir:  tmpDir,
	}, nil
}

func buildBundleSandbox(m *host.Manifest, tmpDir string) (Sandbox, error) {
	if BundleSandboxFactory != nil {
		return BundleSandboxFactory(m, tmpDir)
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("locate host helper: %w", err)
	}
	switch m.Wall.Driver {
	case "process":
		return newBundleProcessSandbox(m, exe)
	case "gvisor":
		return newBundleGVisorSandbox(m, exe, tmpDir)
	case chv.DriverName, firecracker.DriverName, nitro.DriverName:
		return NewMicroVMSandbox(m.ID, exe, m)
	case "plain":
		return NewPlainSandbox(m.ID, exe, filepath.Join(tmpDir, "guest")), nil
	default:
		return nil, host.UserError("wall_unavailable",
			fmt.Sprintf("wall driver %q does not support stopped sandbox access", m.Wall.Driver),
			"Start the session or use a supported wall driver.")
	}
}

type stoppedSandboxLayout struct {
	rootfsDir string
	wsHost    string
	wsGuest   string
	stateHost string
	stateDirs []string
	extraRO   []host.WallMount
	extraRW   []host.WallMount
}

func stoppedWorkspacePaths(m *host.Manifest) (wsHost, wsGuest string) {
	wsHost = m.HostDir()
	wsGuest = process.WorkspaceGuestPath(wsHost)
	if m.Wall != nil && m.Wall.WorkspaceGuest != "" {
		wsGuest = m.Wall.WorkspaceGuest
	}
	return wsHost, wsGuest
}

func resolveStoppedSandboxLayout(m *host.Manifest) (stoppedSandboxLayout, error) {
	rootfsDir, err := host.ResolveWallRootfs(m)
	if err != nil {
		return stoppedSandboxLayout{}, err
	}
	wsHost, wsGuest := stoppedWorkspacePaths(m)
	stateHost := paths.SessionStateDir(m.ID)
	var stateDirs []string
	var extraRO, extraRW []host.WallMount
	if m.Wall != nil {
		extraRO = m.Wall.ExtraRO
		extraRW = m.Wall.ExtraRW
		for _, rel := range m.Wall.StateDirs {
			if st, err := os.Stat(filepath.Join(stateHost, filepath.FromSlash(rel))); err == nil && st.IsDir() {
				stateDirs = append(stateDirs, rel)
			}
		}
	}
	return stoppedSandboxLayout{
		rootfsDir: rootfsDir,
		wsHost:    wsHost,
		wsGuest:   wsGuest,
		stateHost: stateHost,
		stateDirs: stateDirs,
		extraRO:   extraRO,
		extraRW:   extraRW,
	}, nil
}

func newBundleProcessSandbox(m *host.Manifest, helperExe string) (Sandbox, error) {
	layout, err := resolveStoppedSandboxLayout(m)
	if err != nil {
		return nil, err
	}
	extraRO := make([]process.Mount, 0, len(layout.extraRO))
	for _, wm := range layout.extraRO {
		extraRO = append(extraRO, process.Mount{Source: wm.Source, Dest: wm.Dest, ReadOnly: true})
	}
	extraRW := make([]process.Mount, 0, len(layout.extraRW))
	for _, wm := range layout.extraRW {
		extraRW = append(extraRW, process.Mount{Source: wm.Source, Dest: wm.Dest, ReadOnly: false})
	}
	return &processSandbox{
		inner: process.NewSandbox(process.Spec{
			SessionID:      m.ID,
			HelperExe:      helperExe,
			Rootfs:         layout.rootfsDir,
			WorkspaceHost:  layout.wsHost,
			WorkspaceGuest: layout.wsGuest,
			GuestHome:      m.GuestHome(),
			StateHost:      layout.stateHost,
			StateDirs:      layout.stateDirs,
			CacheHost:      paths.SessionCachesDir(m.ID),
			ExtraRO:        extraRO,
			ExtraRW:        extraRW,
			GuestPATH:      envPath(m.Env),
			ShareNet:       false,
		}),
	}, nil
}

func newBundleGVisorSandbox(m *host.Manifest, helperExe, tmpDir string) (Sandbox, error) {
	layout, err := resolveStoppedSandboxLayout(m)
	if err != nil {
		return nil, err
	}
	extraRO := make([]gvisor.Mount, 0, len(layout.extraRO))
	for _, wm := range layout.extraRO {
		extraRO = append(extraRO, gvisor.Mount{Source: wm.Source, Dest: wm.Dest, ReadOnly: true})
	}
	extraRW := make([]gvisor.Mount, 0, len(layout.extraRW))
	for _, wm := range layout.extraRW {
		extraRW = append(extraRW, gvisor.Mount{Source: wm.Source, Dest: wm.Dest, ReadOnly: false})
	}
	return &gvisorSandbox{
		inner: gvisor.NewSandbox(gvisor.Spec{
			SessionID:      m.ID,
			SessionDir:     tmpDir,
			HelperExe:      helperExe,
			Rootfs:         layout.rootfsDir,
			WorkspaceHost:  layout.wsHost,
			WorkspaceGuest: layout.wsGuest,
			GuestHome:      m.GuestHome(),
			StateHost:      layout.stateHost,
			StateDirs:      layout.stateDirs,
			CacheHost:      paths.SessionCachesDir(m.ID),
			ExtraRO:        extraRO,
			ExtraRW:        extraRW,
			GuestPATH:      envPath(m.Env),
		}),
	}, nil
}
