package firecracker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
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

func openSandbox(ctx context.Context, id string) (wall.Sandbox, error) {
	if strings.TrimSpace(id) == "" {
		return nil, errors.New("firecracker open: missing session ID. Try: pass a valid session ID")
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
// grace for the VMM API socket to stop answering.
func (o *OpenedSandbox) Stop(ctx context.Context, grace time.Duration) error {
	if grace <= 0 {
		grace = microvm.DefaultStopGrace
	}
	_ = o.client.SendCtrlAltDel(ctx)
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
	return nil
}

// Kill is a no-op fallback on an opened handle without a parent process PID;
// Firecracker has no immediate-exit HTTP endpoint after start.
func (o *OpenedSandbox) Kill() error { return nil }

// Wait polls until the opened microvm's API socket stops answering.
func (o *OpenedSandbox) Wait() wall.Exit {
	ctx := context.Background()
	for o.running(ctx) {
		time.Sleep(100 * time.Millisecond)
	}
	return wall.Exit{}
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

func (o *OpenedSandbox) running(ctx context.Context) bool {
	if _, err := os.Stat(o.apiSocket); err != nil {
		return false
	}
	tctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	_, err := o.client.GetInstanceInfo(tctx)
	return err == nil
}
