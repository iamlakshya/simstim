package firecracker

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

// OpenedSandbox represents a running Firecracker microvm opened by session ID
// via its API socket (Driver.Open).
type OpenedSandbox struct {
	id          string
	client      *Client
	apiSocket   string
	vsockSocket string
	configPath  string
}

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
	cl := NewClient(apiSock, TransportMMIO)
	if _, err := cl.GetInstanceInfo(ctx); err != nil {
		return nil, fmt.Errorf("microvm %s did not answer Firecracker API: %w. Try: stop or resume the session", id, err)
	}
	return &OpenedSandbox{
		id:          id,
		client:      cl,
		apiSocket:   apiSock,
		vsockSocket: vsockSock,
		configPath:  ConfigPath(id),
	}, nil
}

// Start is not valid on an already-running microvm handle.
func (o *OpenedSandbox) Start(context.Context) (net.Conn, error) {
	return nil, errors.New("microvm sandbox is already running. Try: stop the session before starting it again")
}

// Stop sends SendCtrlAltDel through Firecracker's API socket and waits up to
// grace for the VMM API socket to stop answering. It returns an error if the
// VMM is still answering after grace expires.
func (o *OpenedSandbox) Stop(ctx context.Context, grace time.Duration) error {
	if grace <= 0 {
		grace = microvm.DefaultStopGrace
	}
	cadErr := o.client.SendCtrlAltDel(ctx)
	deadline := time.Now().Add(grace)
	for {
		running, err := o.checkRunning(ctx)
		if err != nil {
			return err
		}
		if !running {
			return nil
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			break
		}
		if err := microvm.WaitPoll(ctx, min(rem, 100*time.Millisecond)); err != nil {
			return err
		}
	}
	if cadErr != nil {
		return fmt.Errorf("firecracker stop %s: SendCtrlAltDel failed (%w) and microvm is still running after %s. Try: stop the session supervisor or terminate the VMM process", o.id, cadErr, grace)
	}
	return fmt.Errorf("firecracker stop %s: microvm did not exit within %s after SendCtrlAltDel. Try: stop the session supervisor or terminate the VMM process", o.id, grace)
}

// Kill reports an explicit error on an opened handle because Firecracker has
// no immediate-exit HTTP endpoint after start and OpenedSandbox owns no PID.
func (o *OpenedSandbox) Kill() error {
	return fmt.Errorf("firecracker kill %s: %w. Try: stop the session supervisor or terminate the VMM process", o.id, microvm.ErrOpenedKillUnsupported)
}

// Wait polls until the opened microvm's API socket stops answering.
func (o *OpenedSandbox) Wait() wall.Exit {
	ctx := context.Background()
	for {
		running, err := o.checkRunning(ctx)
		if err != nil || !running {
			return wall.Exit{}
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// Destroy removes the temporary API socket, vsock socket and fc.json while
// leaving the session disk intact for resume or explicit removal.
func (o *OpenedSandbox) Destroy() error {
	var firstErr error
	for _, p := range []string{o.apiSocket, o.vsockSocket, o.configPath} {
		if p == "" {
			continue
		}
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = fmt.Errorf("remove %s: %w", p, err)
		}
	}
	return firstErr
}

// Abilities reports optional capabilities of an opened Firecracker handle.
func (o *OpenedSandbox) Abilities() wall.Abilities { return wall.Abilities{} }

func (o *OpenedSandbox) checkRunning(ctx context.Context) (bool, error) {
	if err := ctx.Err(); err != nil {
		return true, err
	}
	if _, err := os.Stat(o.apiSocket); err != nil {
		return false, nil //nolint:nilerr // missing VMM socket means microvm is no longer running
	}
	tctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if _, err := o.client.GetInstanceInfo(tctx); err == nil {
		return true, nil
	}
	if err := ctx.Err(); err != nil {
		return true, err
	}
	return false, nil
}
