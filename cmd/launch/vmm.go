package main

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/iamlakshya/simstim/internal/jail"
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/firecracker"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
	"github.com/iamlakshya/simstim/internal/wall/nitro"
)

func slotInitArgs(req startRequest) []string {
	return microvm.InitArgs(microvm.InitOptions{
		KeepSystem:     req.KeepSystem,
		Sudo:           req.Sudo,
		Docker:         req.Docker,
		GuestHome:      req.GuestHome,
		WorkspaceGuest: req.WorkspaceGuest,
	})
}

// buildFixedVMMJail builds the fixed-template VMM jail.Spec and optional config
// file bytes for chv, firecracker or nitro (isolation spec 21.9, ADR 0043).
// No string from the request ever enters argv unchecked.
func buildFixedVMMJail(params vmmLaunchParams) (spec jail.Spec, configJSON []byte, err error) {
	memBytes := params.Req.MemoryMiB << 20
	tools := microvm.DiskVerity{
		Path:          params.ToolsPath,
		RootHash:      params.Req.ToolsRootHash,
		DataBlocks:    params.Req.ToolsDataBlocks,
		HasSuperblock: false,
	}
	img := &microvm.DiskVerity{
		Path:          params.ImagePath,
		RootHash:      params.Req.ImageRootHash,
		DataBlocks:    params.Req.ImageDataBlocks,
		HasSuperblock: true,
	}

	switch params.Driver {
	case chv.DriverName:
		cfg := chv.VMConfig{
			VMMPath:         params.VMMPath,
			APISocket:       params.APISocket,
			VsockSocket:     params.VsockSock,
			KernelPath:      params.KernelPath,
			CPUs:            params.Req.CPUs,
			MemoryBytes:     memBytes,
			Tools:           tools,
			Image:           img,
			AgentsDiskPath:  params.AgentsPath,
			SessionDiskPath: params.DiskPath,
			SessionDirect:   true,
			InitArgs:        slotInitArgs(params.Req),
		}
		argv, err := chv.BuildArgv(cfg)
		if err != nil {
			return jail.Spec{}, nil, fmt.Errorf("build chv argv: %w", err)
		}
		spec = chv.VMMJailSpec(cfg, params.VMMPath, argv)
		spec.Dir = params.SessionDir
		return spec, nil, nil

	case firecracker.DriverName:
		cfg := firecracker.VMConfig{
			VMMPath:         params.VMMPath,
			ConfigPath:      params.ConfigPath,
			APISocket:       params.APISocket,
			VsockSocket:     params.VsockSock,
			KernelPath:      params.KernelPath,
			CPUs:            params.Req.CPUs,
			MemoryBytes:     memBytes,
			Tools:           tools,
			Image:           img,
			AgentsDiskPath:  params.AgentsPath,
			SessionDiskPath: params.DiskPath,
			InitArgs:        slotInitArgs(params.Req),
			Transport:       firecracker.TransportMMIO,
		}
		raw, err := firecracker.MarshalVmmConfig(cfg)
		if err != nil {
			return jail.Spec{}, nil, fmt.Errorf("build firecracker config: %w", err)
		}
		argv, err := firecracker.BuildArgv(cfg)
		if err != nil {
			return jail.Spec{}, nil, fmt.Errorf("build firecracker argv: %w", err)
		}
		spec = firecracker.VMMJailSpec(cfg, params.VMMPath, argv)
		spec.Dir = params.SessionDir
		return spec, raw, nil

	case nitro.DriverName:
		cfg := firecracker.VMConfig{
			VMMPath:         params.VMMPath,
			ConfigPath:      params.ConfigPath,
			APISocket:       params.APISocket,
			VsockSocket:     params.VsockSock,
			KernelPath:      params.KernelPath,
			CPUs:            params.Req.CPUs,
			MemoryBytes:     memBytes,
			Tools:           tools,
			Image:           img,
			AgentsDiskPath:  params.AgentsPath,
			SessionDiskPath: params.DiskPath,
			InitArgs:        slotInitArgs(params.Req),
			Transport:       firecracker.TransportPCI,
		}
		raw, err := nitro.MarshalVmmConfig(cfg)
		if err != nil {
			return jail.Spec{}, nil, fmt.Errorf("build nitro config: %w", err)
		}
		argv, err := nitro.BuildArgv(cfg)
		if err != nil {
			return jail.Spec{}, nil, fmt.Errorf("build nitro argv: %w", err)
		}
		spec = nitro.VMMJailSpec(cfg, params.VMMPath, argv)
		spec.Dir = params.SessionDir
		return spec, raw, nil

	default:
		return jail.Spec{}, nil, fmt.Errorf("unsupported driver %q", params.Driver)
	}
}

// buildSlotBwrapArgs builds strict user+PID+mount+IPC+UTS+net namespace bwrap
// arguments for running a slot VMM, with NO weaker fallback (ADR 0043).
// It drops --die-with-parent so the VMM survives launcher exit and binds
// --sync-fd <syncFD> so bwrap's PID-1 init retains the read-only slotLease fd
// outside the VMM's final files.
func buildSlotBwrapArgs(spec jail.Spec, syncFD int) ([]string, error) {
	if syncFD < 3 {
		return nil, errors.New("slot lease sync fd must be >= 3")
	}
	base, err := jail.BuildBwrapArgs(spec)
	if err != nil {
		return nil, fmt.Errorf("build bwrap args: %w", err)
	}
	args := make([]string, 0, len(base)+2)
	insertedSync := false
	for _, tok := range base {
		if tok == "--die-with-parent" {
			continue
		}
		if tok == "--" && !insertedSync {
			args = append(args, "--sync-fd", strconv.Itoa(syncFD))
			insertedSync = true
		}
		args = append(args, tok)
	}
	if !insertedSync {
		return nil, errors.New("bwrap args missing command separator")
	}
	return args, nil
}
