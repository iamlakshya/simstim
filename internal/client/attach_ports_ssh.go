package client

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/diag"
)

const attachForwardWaitDelay = 2 * time.Second

func newAttachForwardLeaseID() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(buf[:])
}

func isPortGrantAlreadyGone(err error) bool {
	var ue *UserError
	if !errors.As(err, &ue) {
		return false
	}
	return ue.Code == "session_gone" || ue.Code == "not_found"
}

func formatPortRevokeWarning(hostName, sessionID string, ports []int, err error) string {
	nums := make([]string, len(ports))
	for i, p := range ports {
		nums[i] = strconv.Itoa(p)
	}
	detail := "unknown error"
	if err != nil {
		detail = CleanLine(err.Error())
	}
	return fmt.Sprintf("could not revoke forwarded port(s) %s on %s/%s: %s",
		strings.Join(nums, ", "), CleanLine(hostName), CleanLine(sessionID), detail)
}

func (f *attachPortForwarder) preparePair(ctx context.Context, p Port, localPort int) (ForwardPair, bool, bool) {
	if !f.walled {
		return ForwardPair{
			Local:      localPort,
			RemoteHost: ForwardRemoteHost(p.Address),
			Remote:     p.Port,
		}, false, true
	}
	if f.conn == nil || !f.conn.HasFeature("port.grant") {
		return ForwardPair{}, false, false
	}
	gctx, gcancel := context.WithTimeout(ctx, 5*time.Second)
	grant, err := attachGrantPort(gctx, f.conn, f.sessionID, p.Port, f.leaseID)
	gcancel()
	if err != nil {
		DebugLog().Debug("attach port grant failed", diag.CatKey, diag.CatNet, "port", p.Port, "err", err)
		return ForwardPair{}, false, false
	}
	// Lease-aware supervisors echo grant.Lease even when AlreadyGranted is true
	// (shared with another attach or a policy grant), so every caller releases
	// its own lease on teardown. Legacy supervisors return an empty Lease and
	// fall back to !grant.AlreadyGranted.
	ownedGrant := grant.Lease != "" || !grant.AlreadyGranted
	return ForwardPair{
		Local:        localPort,
		Remote:       p.Port,
		RemoteSocket: grant.Socket,
	}, ownedGrant, true
}

// revokePorts releases f's port leases, falling back once to a fresh control
// connection when the pooled connection is missing or fails for any port.
func (f *attachPortForwarder) revokePorts(ctx context.Context, ports []int) ([]int, error) {
	ports = uniqueSortedPorts(ports)
	if len(ports) == 0 {
		return nil, nil
	}
	remaining := ports
	var lastErr error
	if f.conn != nil {
		failed, err := revokePortsWithConn(ctx, f.conn, f.sessionID, remaining, f.leaseID)
		if len(failed) == 0 {
			return nil, nil
		}
		lastErr = err
		remaining = failed
		// The pooled connection may be dead; drop it before retrying on a fresh dial.
		f.conn.Close()
		f.conn = nil
	}
	failed, err := revokePortsByDial(ctx, f.host, f.sessionID, remaining, f.leaseID)
	if err != nil {
		lastErr = err
	}
	return failed, lastErr
}

func uniqueSortedPorts(ports []int) []int {
	if len(ports) == 0 {
		return nil
	}
	out := slices.Clone(ports)
	slices.Sort(out)
	return slices.Compact(out)
}

func revokePortsWithConn(ctx context.Context, conn *Conn, sessionID string, ports []int, leaseID string) ([]int, error) {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	var failed []int
	var firstErr error
	for _, port := range ports {
		if err := attachRevokePort(rctx, conn, sessionID, port, leaseID); err != nil && !isPortGrantAlreadyGone(err) {
			failed = append(failed, port)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return failed, firstErr
}

func revokePortsByDial(ctx context.Context, h Host, sessionID string, ports []int, leaseID string) ([]int, error) {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	conn, err := attachDialForPorts(rctx, h)
	if err != nil {
		return slices.Clone(ports), err
	}
	defer conn.Close()
	return revokePortsWithConn(rctx, conn, sessionID, ports, leaseID)
}

func configureQuietSSHForwardCmd(cmd *exec.Cmd) {
	// Leave Stdout and Stderr nil so os/exec connects both straight to /dev/null
	// without spawning pipes or copy goroutines, and bound Wait with WaitDelay
	// in case a descendant inherits file descriptors.
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	cmd.WaitDelay = attachForwardWaitDelay
}

func startQuietSSHForward(ctx context.Context, h Host, pair ForwardPair) (chan struct{}, error) {
	s := NewSSH(ctx, h, false)
	cmd, err := s.Forward(ctx, []ForwardPair{pair})
	if err != nil {
		return nil, err
	}
	configureQuietSSHForwardCmd(cmd)
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start port forward: %w", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = cmd.Wait()
	}()
	if err := waitSSHForwardReady(ctx, pair.Local, done); err != nil {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-done
		return nil, err
	}
	return done, nil
}

// waitSSHForwardReady confirms ssh stayed alive and bound 127.0.0.1:localPort
// before the forwarder records an active marker or emits an OSC 777 notice.
// Checking !attachPortIsFree avoids sending a dummy TCP connection to the dev
// server inside the session.
func waitSSHForwardReady(ctx context.Context, localPort int, done <-chan struct{}) error {
	deadline := time.NewTimer(attachForwardBindTimeout)
	defer deadline.Stop()
	ticker := time.NewTicker(attachForwardBindPoll)
	defer ticker.Stop()

	for {
		select {
		case <-done:
			return errors.New("ssh port forward exited before binding")
		case <-ctx.Done():
			return fmt.Errorf("ssh port forward cancelled: %w", ctx.Err())
		case <-deadline.C:
			return errors.New("ssh port forward did not bind local port in time")
		case <-ticker.C:
			if attachPortIsFree(ctx, localPort) {
				continue
			}
			settle := time.NewTimer(attachForwardSettleDelay)
			select {
			case <-done:
				settle.Stop()
				return errors.New("ssh port forward exited after port became busy")
			case <-ctx.Done():
				settle.Stop()
				return fmt.Errorf("ssh port forward cancelled: %w", ctx.Err())
			case <-settle.C:
				return nil
			}
		}
	}
}
