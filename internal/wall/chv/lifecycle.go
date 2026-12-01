package chv

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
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
// for the VMM API socket to stop answering, escalating to shutdown-vmm if
// power-button fails or grace expires.
func (o *OpenedSandbox) Stop(ctx context.Context, grace time.Duration) error {
	if grace <= 0 {
		grace = microvm.DefaultStopGrace
	}
	deadline := time.Now().Add(grace)
	pbErr := PowerButton(ctx, o.chRemotePath, o.apiSocket)
	if pbErr != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return ctx.Err()
		}
		if running, cerr := o.checkRunning(context.WithoutCancel(ctx)); cerr == nil && !running {
			return nil
		}
		if kerr := o.killCtx(context.WithoutCancel(ctx)); kerr != nil {
			return errors.Join(pbErr, kerr)
		}
		return nil
	}
	for {
		running, err := o.checkRunning(ctx)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return o.killCtx(context.WithoutCancel(ctx))
			}
			return err
		}
		if !running {
			return nil
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return o.killCtx(context.WithoutCancel(ctx))
		}
		if err := microvm.WaitPoll(ctx, min(rem, 100*time.Millisecond)); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return o.killCtx(context.WithoutCancel(ctx))
			}
			return err
		}
	}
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
	for {
		running, err := o.checkRunning(ctx)
		if err != nil {
			return fmt.Errorf("microvm %s still running after ch-remote shutdown-vmm: %w. Try: stop the session supervisor or terminate the VMM process", o.id, err)
		}
		if !running {
			return nil
		}
		if err := microvm.WaitPoll(ctx, 100*time.Millisecond); err != nil {
			return fmt.Errorf("microvm %s still running after ch-remote shutdown-vmm: %w. Try: stop the session supervisor or terminate the VMM process", o.id, err)
		}
	}
}

// Wait polls until the opened microvm's API socket stops answering or an
// inspection error occurs.
func (o *OpenedSandbox) Wait() wall.Exit {
	return microvm.WaitSocketGone(o.checkRunning)
}

// Destroy removes the microvm's temporary VMM and vsock sockets while leaving
// the session disk intact for resume or explicit deletion.
func (o *OpenedSandbox) Destroy() error {
	return microvm.RemoveSocketPaths(o.apiSocket, o.vsockSocket)
}

// Abilities reports optional capabilities of an opened microvm handle.
func (o *OpenedSandbox) Abilities() wall.Abilities { return wall.Abilities{} }

func (o *OpenedSandbox) checkRunning(ctx context.Context) (bool, error) {
	return microvm.CheckSocketRunning(
		ctx,
		o.apiSocket,
		func(tctx context.Context) error {
			_, err := Info(tctx, o.chRemotePath, o.apiSocket)
			return err
		},
		func(err error) bool {
			var ee *exec.ExitError
			return errors.As(err, &ee) && microvm.ProbeUnixSocketGone(o.apiSocket)
		},
	)
}
