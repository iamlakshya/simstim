package chv

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

// OpenedSandbox represents a running Cloud Hypervisor microvm opened by
// session ID via its VMM API socket (Driver.Open, P3.6). It supports graceful
// ACPI shutdown, socket cleanup and exit waiting without needing the original
// parent process handle.
type OpenedSandbox struct {
	id           string
	chRemotePath string
	apiSocket    string
	vsockSocket  string
}

// openSandbox implements Driver.Open(ctx, sessionDir).
func openSandbox(ctx context.Context, sessionDir string) (wall.Sandbox, error) {
	id, err := microvm.SessionIDFromOpenArg(DriverName, sessionDir)
	if err != nil {
		return nil, err
	}
	apiSock := paths.VMMSocket(id)
	vsockSock := paths.VsockSocket(id)
	if _, err := os.Stat(apiSock); err != nil {
		return nil, fmt.Errorf("microvm %s is not running (no VMM socket at %s). Try: wake it with attach or resume", id, apiSock)
	}
	rp := DefaultRuntimePaths()
	if b, err := ResolveRuntimeBundle(""); err == nil && b.CHRemote != "" {
		rp.CHRemote = b.CHRemote
	}
	if _, err := Info(ctx, rp.CHRemote, apiSock); err != nil {
		return nil, fmt.Errorf("microvm %s did not answer ch-remote info: %w. Try: stop or resume the session", id, err)
	}
	return &OpenedSandbox{
		id:           id,
		chRemotePath: rp.CHRemote,
		apiSocket:    apiSock,
		vsockSocket:  vsockSock,
	}, nil
}

// Start is not valid on an already-running microvm handle.
func (o *OpenedSandbox) Start(context.Context) (net.Conn, error) {
	return nil, errors.New("microvm sandbox is already running. Try: stop the session before starting it again")
}

// Stop sends an ACPI power-button event via ch-remote and waits up to grace
// for the VMM API socket to stop answering.
func (o *OpenedSandbox) Stop(ctx context.Context, grace time.Duration) error {
	if grace <= 0 {
		grace = microvm.DefaultStopGrace
	}
	_ = PowerButton(ctx, o.chRemotePath, o.apiSocket)
	deadline := time.Now().Add(grace)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !o.running(ctx) {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return o.killCtx(ctx)
}

// Kill asks Cloud Hypervisor to exit immediately via ch-remote shutdown-vmm
// and waits boundedly for the API socket to stop answering.
func (o *OpenedSandbox) Kill() error {
	return o.killCtx(context.Background())
}

func (o *OpenedSandbox) killCtx(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	if err := ShutdownVMM(ctx, o.chRemotePath, o.apiSocket); err != nil {
		return err
	}
	for o.running(ctx) {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("microvm %s still running after ch-remote shutdown-vmm: %w. Try: stop the session supervisor or terminate the VMM process", o.id, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil
}

// Wait polls until the opened microvm's API socket stops answering.
func (o *OpenedSandbox) Wait() wall.Exit {
	ctx := context.Background()
	for o.running(ctx) {
		time.Sleep(100 * time.Millisecond)
	}
	return wall.Exit{}
}

// Destroy removes the microvm's temporary VMM and vsock sockets while leaving
// the session disk intact for resume or explicit deletion.
func (o *OpenedSandbox) Destroy() error {
	var firstErr error
	for _, p := range []string{o.apiSocket, o.vsockSocket} {
		if p == "" {
			continue
		}
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = fmt.Errorf("remove %s: %w", p, err)
		}
	}
	return firstErr
}

// Abilities reports optional capabilities of an opened microvm handle.
func (o *OpenedSandbox) Abilities() wall.Abilities { return wall.Abilities{} }

func (o *OpenedSandbox) running(ctx context.Context) bool {
	if _, err := os.Stat(o.apiSocket); err != nil {
		return false
	}
	tctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	_, err := Info(tctx, o.chRemotePath, o.apiSocket)
	return err == nil
}
