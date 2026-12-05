package client

import (
	"context"
	"errors"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestConfigureQuietSSHForwardCmdNoPipesAndWaitDelay(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cmd := exec.CommandContext(ctx, "ssh")
	configureQuietSSHForwardCmd(cmd)
	if cmd.Stdin != nil || cmd.Stdout != nil || cmd.Stderr != nil {
		t.Fatalf("stdio not nil: in=%v out=%v err=%v", cmd.Stdin, cmd.Stdout, cmd.Stderr)
	}
	if cmd.WaitDelay <= 0 {
		t.Fatalf("WaitDelay = %v, want > 0", cmd.WaitDelay)
	}

	if runtime.GOOS == "windows" {
		return
	}
	// Verify a background descendant does not hang cmd.Wait when Stdout/Stderr
	// are bound directly to /dev/null rather than io.Discard pipes.
	childCtx, childCancel := context.WithCancel(context.Background())
	c := exec.CommandContext(childCtx, "sh", "-c", "sleep 30 & sleep 30")
	configureQuietSSHForwardCmd(c)
	if err := c.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	time.Sleep(30 * time.Millisecond)
	childCancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("cmd.Wait hung after cancel with background descendant")
	}
}

func TestAttachPortForwarderLeasedConcurrentAndPolicyGrants(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())

	origPoll, origDelay := attachPortPollInterval, attachPortInitialDelay
	origFree, origPick := attachPortIsFree, attachPickFreePort
	origDial, origPorts := attachDialForPorts, attachSessionPorts
	origGrant, origRevoke, origStart := attachGrantPort, attachRevokePort, attachStartForward
	t.Cleanup(func() {
		attachPortPollInterval, attachPortInitialDelay = origPoll, origDelay
		attachPortIsFree, attachPickFreePort = origFree, origPick
		attachDialForPorts, attachSessionPorts = origDial, origPorts
		attachGrantPort, attachRevokePort, attachStartForward = origGrant, origRevoke, origStart
	})
	attachPortPollInterval = 20 * time.Millisecond
	attachPortInitialDelay = 0
	attachPortIsFree = func(context.Context, int) bool { return true }
	attachPickFreePort = func(context.Context) int { return 44000 }

	var mu sync.Mutex
	leases := map[int]map[string]bool{
		3000: {},
		8080: {},
	}
	policyGranted := map[int]bool{8080: true}
	var grantLog []struct {
		port  int
		lease string
	}
	var revokeLog []struct {
		port  int
		lease string
	}

	attachDialForPorts = func(context.Context, Host) (*Conn, error) {
		closed := make(chan struct{})
		close(closed)
		return &Conn{stdin: nopWriteCloser{}, done: closed, err: ErrClosed, Features: []string{"port.grant"}}, nil
	}
	attachSessionPorts = func(context.Context, *Conn, string) ([]Port, error) {
		return []Port{
			{Port: 3000, Address: "127.0.0.1", Claimed: true},
			{Port: 8080, Address: "127.0.0.1", Claimed: true},
		}, nil
	}
	attachGrantPort = func(_ context.Context, _ *Conn, _ string, port int, lease string) (PortGrantResult, error) {
		mu.Lock()
		defer mu.Unlock()
		already := policyGranted[port] || len(leases[port]) > 0
		leases[port][lease] = true
		grantLog = append(grantLog, struct {
			port  int
			lease string
		}{port: port, lease: lease})
		return PortGrantResult{
			Port:           port,
			Socket:         "/tmp/port.sock",
			AlreadyGranted: already,
			Lease:          lease,
		}, nil
	}
	attachRevokePort = func(_ context.Context, _ *Conn, _ string, port int, lease string) error {
		mu.Lock()
		defer mu.Unlock()
		delete(leases[port], lease)
		revokeLog = append(revokeLog, struct {
			port  int
			lease string
		}{port: port, lease: lease})
		return nil
	}
	attachStartForward = func(ctx context.Context, _ Host, _ ForwardPair) (chan struct{}, error) {
		done := make(chan struct{})
		go func() {
			<-ctx.Done()
			close(done)
		}()
		return done, nil
	}

	h := Host{Name: "box", SSH: "dev@box"}
	iso := NewStore(Roots{StateDir: t.TempDir()})
	isoCtx := WithStore(context.Background(), iso)
	stop1 := startAttachPortForwarder(isoCtx, h, "abcd2345", true, nil, nil, nil)
	waitUntil(t, 5*time.Second, "first attach acquires leases for 3000 and 8080", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(leases[3000]) == 1 && len(leases[8080]) == 1
	})
	if rec, ok := iso.LookupActiveForward("box", "abcd2345", 3000); !ok || rec.LocalPort != 3000 {
		t.Fatalf("iso.LookupActiveForward(3000) = (%+v, %v), want active local port 3000", rec, ok)
	}
	if _, ok := DefaultStore().LookupActiveForward("box", "abcd2345", 3000); ok {
		t.Fatal("isolated attach port forward leaked marker into DefaultStore")
	}

	stop2 := startAttachPortForwarder(isoCtx, h, "abcd2345", true, nil, nil, nil)
	waitUntil(t, 5*time.Second, "second attach acquires distinct leases for 3000 and 8080", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(leases[3000]) == 2 && len(leases[8080]) == 2
	})

	mu.Lock()
	for _, g := range grantLog {
		if g.lease == "" {
			t.Fatalf("grant for port %d used empty lease", g.port)
		}
	}
	mu.Unlock()

	// Detaching attach 1 must release only attach 1's leases (including for
	// policy-granted port 8080) while leaving attach 2's leases active.
	stop1()
	mu.Lock()
	if len(leases[3000]) != 1 || len(leases[8080]) != 1 {
		t.Fatalf("after stop1 leases = 3000:%v 8080:%v, want 1 active lease each", leases[3000], leases[8080])
	}
	mu.Unlock()

	// Detaching attach 2 releases the remaining leases cleanly.
	stop2()
	if _, ok := iso.LookupActiveForward("box", "abcd2345", 3000); ok {
		t.Fatal("iso.LookupActiveForward(3000) still active after both attaches stopped")
	}
	mu.Lock()
	if len(leases[3000]) != 0 || len(leases[8080]) != 0 {
		t.Fatalf("after stop2 leases = 3000:%v 8080:%v, want 0", leases[3000], leases[8080])
	}
	if len(revokeLog) != 4 {
		t.Fatalf("revokeLog len = %d, want 4", len(revokeLog))
	}
	mu.Unlock()

	// Legacy supervisor (empty Lease with AlreadyGranted=true) keeps !AlreadyGranted fallback.
	attachGrantPort = func(_ context.Context, _ *Conn, _ string, port int, _ string) (PortGrantResult, error) {
		return PortGrantResult{Port: port, Socket: "/tmp/legacy.sock", AlreadyGranted: true, Lease: ""}, nil
	}
	f := &attachPortForwarder{
		walled:    true,
		sessionID: "abcd2345",
		leaseID:   "lease-x",
		conn:      &Conn{Features: []string{"port.grant"}},
	}
	_, owned, ok := f.preparePair(context.Background(), Port{Port: 8080, Claimed: true}, 8080)
	if !ok || owned {
		t.Fatalf("legacy already-granted preparePair = owned:%v ok:%v, want false, true", owned, ok)
	}
}

func TestAttachPortForwarderRevokeRetryFreshDialAndWarning(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())

	origPoll, origDelay := attachPortPollInterval, attachPortInitialDelay
	origFree := attachPortIsFree
	origDial, origPorts := attachDialForPorts, attachSessionPorts
	origGrant, origRevoke, origStart := attachGrantPort, attachRevokePort, attachStartForward
	t.Cleanup(func() {
		attachPortPollInterval, attachPortInitialDelay = origPoll, origDelay
		attachPortIsFree = origFree
		attachDialForPorts, attachSessionPorts = origDial, origPorts
		attachGrantPort, attachRevokePort, attachStartForward = origGrant, origRevoke, origStart
	})
	attachPortPollInterval = 20 * time.Millisecond
	attachPortInitialDelay = 0
	attachPortIsFree = func(context.Context, int) bool { return true }
	attachStartForward = func(ctx context.Context, _ Host, _ ForwardPair) (chan struct{}, error) {
		done := make(chan struct{})
		go func() {
			<-ctx.Done()
			close(done)
		}()
		return done, nil
	}
	attachGrantPort = func(_ context.Context, _ *Conn, _ string, port int, lease string) (PortGrantResult, error) {
		return PortGrantResult{Port: port, Socket: "/tmp/port.sock", Lease: lease}, nil
	}

	h := Host{Name: "box", SSH: "dev@box"}

	t.Run("fresh dial recovers failed pooled revoke and retries pending across polls", func(t *testing.T) {
		var mu sync.Mutex
		currentPorts := []Port{{Port: 3000, Address: "127.0.0.1", Claimed: true}}
		dialCount := 0
		revokeAttempts := 0
		revoked := false

		attachDialForPorts = func(context.Context, Host) (*Conn, error) {
			mu.Lock()
			dialCount++
			mu.Unlock()
			closed := make(chan struct{})
			close(closed)
			return &Conn{stdin: nopWriteCloser{}, done: closed, err: ErrClosed, Features: []string{"port.grant"}}, nil
		}
		attachSessionPorts = func(context.Context, *Conn, string) ([]Port, error) {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(currentPorts), nil
		}
		// Fail the first two attempts (pooled conn + immediate fresh dial), then succeed on the next poll retry.
		attachRevokePort = func(_ context.Context, _ *Conn, _ string, port int, _ string) error {
			mu.Lock()
			defer mu.Unlock()
			revokeAttempts++
			if revokeAttempts <= 2 {
				return errors.New("bridge disconnected")
			}
			revoked = true
			return nil
		}

		forwarded := make(chan struct{}, 1)
		stop := startAttachPortForwarder(context.Background(), h, "abcd2345", true,
			func(ForwardPair, bool) {
				select {
				case forwarded <- struct{}{}:
				default:
				}
			}, nil, nil)
		<-forwarded

		// Stop the guest listener so port 3000 must be revoked.
		mu.Lock()
		currentPorts = nil
		mu.Unlock()

		waitUntil(t, 5*time.Second, "pending revoke succeeds on later poll", func() bool {
			mu.Lock()
			defer mu.Unlock()
			return revoked
		})
		stop()

		mu.Lock()
		gotDials, gotAttempts := dialCount, revokeAttempts
		mu.Unlock()
		if gotDials < 2 {
			t.Fatalf("dialCount = %d, want >= 2 (fresh dial fallback after pooled revoke failed)", gotDials)
		}
		if gotAttempts != 3 {
			t.Fatalf("revokeAttempts = %d, want 3", gotAttempts)
		}
	})

	t.Run("cleanup surfaces warning when revoke keeps failing and ignores already_gone", func(t *testing.T) {
		var mu sync.Mutex
		var cleanupPorts []int
		var cleanupErr error
		var warnings []string

		attachDialForPorts = func(context.Context, Host) (*Conn, error) {
			closed := make(chan struct{})
			close(closed)
			return &Conn{stdin: nopWriteCloser{}, done: closed, err: ErrClosed, Features: []string{"port.grant"}}, nil
		}
		attachSessionPorts = func(context.Context, *Conn, string) ([]Port, error) {
			return []Port{
				{Port: 3000, Address: "127.0.0.1", Claimed: true},
				{Port: 4000, Address: "127.0.0.1", Claimed: true},
			}, nil
		}
		attachRevokePort = func(_ context.Context, _ *Conn, _ string, port int, _ string) error {
			if port == 4000 {
				return &UserError{Code: "session_gone", Msg: "session ended"}
			}
			return errors.New("timeout waiting for supervisor")
		}

		var forwardCount int
		stop := startAttachPortForwarder(context.Background(), h, "abcd2345", true,
			func(ForwardPair, bool) {
				mu.Lock()
				forwardCount++
				mu.Unlock()
			},
			func(msg string) {
				mu.Lock()
				warnings = append(warnings, msg)
				mu.Unlock()
			},
			func(ports []int, err error) {
				mu.Lock()
				cleanupPorts = slices.Clone(ports)
				cleanupErr = err
				mu.Unlock()
			},
		)
		waitUntil(t, 5*time.Second, "both ports forwarded", func() bool {
			mu.Lock()
			defer mu.Unlock()
			return forwardCount == 2
		})
		stop()

		mu.Lock()
		gotPorts, gotErr, gotWarnings := slices.Clone(cleanupPorts), cleanupErr, slices.Clone(warnings)
		mu.Unlock()
		if !slices.Equal(gotPorts, []int{3000}) {
			t.Fatalf("cleanupPorts = %v, want [3000] (4000 returned session_gone)", gotPorts)
		}
		if gotErr == nil || !strings.Contains(gotErr.Error(), "timeout") {
			t.Fatalf("cleanupErr = %v, want timeout error", gotErr)
		}
		if len(gotWarnings) != 0 {
			t.Fatalf("unexpected live warnings = %v", gotWarnings)
		}
	})

	t.Run("bounded live revoke retries stop and warn after maxPortRevokeAttempts", func(t *testing.T) {
		var mu sync.Mutex
		currentPorts := []Port{{Port: 3000, Address: "127.0.0.1", Claimed: true}}
		var warnings []string

		attachDialForPorts = func(context.Context, Host) (*Conn, error) {
			closed := make(chan struct{})
			close(closed)
			return &Conn{stdin: nopWriteCloser{}, done: closed, err: ErrClosed, Features: []string{"port.grant"}}, nil
		}
		attachSessionPorts = func(context.Context, *Conn, string) ([]Port, error) {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(currentPorts), nil
		}
		attachRevokePort = func(context.Context, *Conn, string, int, string) error {
			return errors.New("permanent revoke error")
		}

		forwarded := make(chan struct{}, 1)
		stop := startAttachPortForwarder(context.Background(), h, "abcd2345", true,
			func(ForwardPair, bool) {
				select {
				case forwarded <- struct{}{}:
				default:
				}
			},
			func(msg string) {
				mu.Lock()
				warnings = append(warnings, msg)
				mu.Unlock()
			}, nil)
		<-forwarded

		mu.Lock()
		currentPorts = nil
		mu.Unlock()

		waitUntil(t, 5*time.Second, "bounded revoke gives up with warning", func() bool {
			mu.Lock()
			defer mu.Unlock()
			return len(warnings) == 1
		})
		stop()

		mu.Lock()
		msg := warnings[0]
		mu.Unlock()
		if !strings.Contains(msg, "3000") || !strings.Contains(msg, "permanent revoke error") {
			t.Fatalf("warning = %q, want port 3000 and error", msg)
		}
	})
}
