package cli

import (
	"context"
	"net"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/paths"
)

func TestAgentPortForwarderUnwalledAndBusyPort(t *testing.T) {
	withFake(t, nil)
	origPoll, origDelay := agentPortPollInterval, agentPortInitialDelay
	origFree, origDial, origStart, origPorts := agentPortIsFree, agentDialForPorts, agentStartForward, sessionPorts
	t.Cleanup(func() {
		agentPortPollInterval, agentPortInitialDelay = origPoll, origDelay
		agentPortIsFree, agentDialForPorts, agentStartForward, sessionPorts = origFree, origDial, origStart, origPorts
	})
	agentPortPollInterval = 25 * time.Millisecond
	agentPortInitialDelay = 0

	var mu sync.Mutex
	currentPorts := []client.Port{
		{Port: 3000, Address: "127.0.0.1"},
		{Port: 8080, Address: "::1"},
	}
	var started []client.ForwardPair
	var stopped []int

	agentDialForPorts = func(ctx context.Context, host client.Host) (*client.Conn, error) {
		return client.Dial(ctx, host, false)
	}
	sessionPorts = func(context.Context, *client.Conn, string) ([]client.Port, error) {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(currentPorts), nil
	}
	// Mark 8080 as busy on laptop so only 3000 forwards.
	agentPortIsFree = func(_ context.Context, port int) bool {
		return port != 8080
	}
	agentStartForward = func(ctx context.Context, _ client.Host, pair client.ForwardPair) (chan struct{}, error) {
		mu.Lock()
		started = append(started, pair)
		mu.Unlock()
		done := make(chan struct{})
		go func() {
			<-ctx.Done()
			mu.Lock()
			stopped = append(stopped, pair.Local)
			mu.Unlock()
			close(done)
		}()
		return done, nil
	}

	h := client.Host{Name: "box", SSH: "dev@box", Machine: &client.Machine{Provider: "fake", ID: "fake-box"}}
	stop := startAgentPortForwarder(context.Background(), h, "abcd2345", false)

	hosttest.WaitFor(t, 5*time.Second, "port 3000 forwarded", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(started) == 1
	})
	mu.Lock()
	got := started[0]
	mu.Unlock()
	if got.Local != 3000 || got.Remote != 3000 || got.RemoteHost != "127.0.0.1" || got.RemoteSocket != "" {
		t.Fatalf("unexpected forward pair: %+v", got)
	}

	// Add port 5173 dynamically while attached.
	mu.Lock()
	currentPorts = append(currentPorts, client.Port{Port: 5173, Address: "0.0.0.0"})
	mu.Unlock()
	hosttest.WaitFor(t, 5*time.Second, "port 5173 forwarded", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(started) == 2
	})

	// Remove port 3000 while attached and verify it tears down.
	mu.Lock()
	currentPorts = []client.Port{{Port: 5173, Address: "0.0.0.0"}}
	mu.Unlock()
	hosttest.WaitFor(t, 5*time.Second, "port 3000 torn down", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return slices.Contains(stopped, 3000)
	})

	// Stopping the forwarder tears down remaining forwards cleanly.
	stop()
	mu.Lock()
	defer mu.Unlock()
	if !slices.Contains(stopped, 5173) {
		t.Fatalf("stopped ports = %v, want 3000 and 5173", stopped)
	}
	for _, p := range started {
		if p.Local == 8080 {
			t.Fatalf("busy local port 8080 should have been skipped: %+v", started)
		}
	}
}

func TestAgentPortForwarderWalledGrantsAndRevokes(t *testing.T) {
	th := newTestHost(t)
	s, err := host.New(host.NewArgs{
		Name: "walled-auto",
		Cwd:  "~",
		Wall: "plain",
		Argv: []string{"/bin/sh", "-c", "exec sleep 60"},
	})
	if err != nil {
		t.Fatalf("new walled session: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	stalePort := port + 1
	if stalePort > 65535 {
		stalePort = port - 1
	}

	origPoll, origDelay := agentPortPollInterval, agentPortInitialDelay
	origFree, origDial, origStart, origPorts := agentPortIsFree, agentDialForPorts, agentStartForward, sessionPorts
	t.Cleanup(func() {
		agentPortPollInterval, agentPortInitialDelay = origPoll, origDelay
		agentPortIsFree, agentDialForPorts, agentStartForward, sessionPorts = origFree, origDial, origStart, origPorts
	})
	agentPortPollInterval = 25 * time.Millisecond
	agentPortInitialDelay = 0

	var portsMu sync.Mutex
	currentPorts := []client.Port{
		{Port: port, Address: "127.0.0.1", Claimed: true},
		{Port: stalePort, Address: "127.0.0.1", Claimed: false, Granted: true},
	}

	agentDialForPorts = func(ctx context.Context, host client.Host) (*client.Conn, error) {
		return client.Dial(ctx, host, false)
	}
	sessionPorts = func(context.Context, *client.Conn, string) ([]client.Port, error) {
		portsMu.Lock()
		defer portsMu.Unlock()
		return slices.Clone(currentPorts), nil
	}
	agentPortIsFree = func(context.Context, int) bool { return true }

	var mu sync.Mutex
	var gotPairs []client.ForwardPair
	var stoppedPorts []int
	agentStartForward = func(ctx context.Context, _ client.Host, pair client.ForwardPair) (chan struct{}, error) {
		mu.Lock()
		gotPairs = append(gotPairs, pair)
		mu.Unlock()
		done := make(chan struct{})
		go func() {
			<-ctx.Done()
			mu.Lock()
			stoppedPorts = append(stoppedPorts, pair.Local)
			mu.Unlock()
			close(done)
		}()
		return done, nil
	}

	stop := startAgentPortForwarder(context.Background(), th.ch, s.ID, true)
	defer stop()
	hosttest.WaitFor(t, 5*time.Second, "walled port forwarded", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(gotPairs) == 1
	})
	mu.Lock()
	pair := gotPairs[0]
	mu.Unlock()
	wantSock := paths.PortSocket(s.ID, port)
	if pair.Local != port || pair.Remote != port || pair.RemoteSocket != wantSock {
		t.Fatalf("walled forward pair = %+v, want Local=%d Remote=%d RemoteSocket=%q", pair, port, port, wantSock)
	}
	if _, err := os.Stat(wantSock); err != nil {
		t.Fatalf("expected granted port socket %s while attached: %v", wantSock, err)
	}

	// Simulate the guest server stopping while supervisor.mergePorts still
	// reports the active grant with Claimed=false, Granted=true.
	portsMu.Lock()
	currentPorts = []client.Port{
		{Port: port, Address: "127.0.0.1", Claimed: false, Granted: true},
	}
	portsMu.Unlock()

	hosttest.WaitFor(t, 5*time.Second, "stopped walled port forward cancelled and revoked while attached", func() bool {
		mu.Lock()
		cancelled := slices.Contains(stoppedPorts, port)
		mu.Unlock()
		_, statErr := os.Stat(wantSock)
		return cancelled && os.IsNotExist(statErr)
	})

	mu.Lock()
	defer mu.Unlock()
	for _, p := range gotPairs {
		if p.Local == stalePort {
			t.Fatalf("stale un-claimed grant port %d should not have been forwarded: %+v", stalePort, gotPairs)
		}
	}
}
