//go:build !windows

package client_test

import (
	"bytes"
	"context"
	"net"
	"os"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/paths"
)

func TestAttachForwardsPortsWithOSC777AndRespectsOff(t *testing.T) {
	t.Run("attached mode notifies and handles busy port", func(t *testing.T) {
		r := newAttachRun(t)
		r.ch.SSH = "dev@box"
		id := r.session("printf 'READY\\n'; exec sleep 60")

		var mu sync.Mutex
		var started []client.ForwardPair
		restore := client.SetAttachPortHooksForTest(client.AttachPortHooks{
			PollInterval: 25 * time.Millisecond,
			InitialDelay: 0,
			IsFree: func(_ context.Context, port int) bool {
				return port != 8080
			},
			PickFree: func(context.Context) int { return 44123 },
			Dial: func(ctx context.Context, h client.Host) (*client.Conn, error) {
				return client.Dial(ctx, h, false)
			},
			Ports: func(context.Context, *client.Conn, string) ([]client.Port, error) {
				return []client.Port{
					{Port: 3000, Address: "127.0.0.1"},
					{Port: 8080, Address: "127.0.0.1"},
				}, nil
			},
			StartForward: func(ctx context.Context, _ client.Host, pair client.ForwardPair) (chan struct{}, error) {
				mu.Lock()
				started = append(started, pair)
				mu.Unlock()
				done := make(chan struct{})
				go func() {
					<-ctx.Done()
					close(done)
				}()
				return done, nil
			},
		})
		t.Cleanup(restore)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		settings := client.DefaultSettings()
		done := r.attach(ctx, id, settings)
		r.term.WaitFor("READY")

		title := brand.DisplayName + " · box"
		wantExact := "\x1b]777;notify;" + title + ";3000 → http://127.0.0.1:3000\x1b\\"
		wantBusy := "\x1b]777;notify;" + title + ";8080 → http://127.0.0.1:44123 (port 8080 was busy)\x1b\\"
		r.term.WaitFor(wantExact)
		r.term.WaitFor(wantBusy)

		// Active forward markers are visible while attached.
		if rec, ok := client.LookupActiveForward("box", id, 8080); !ok || rec.LocalPort != 44123 {
			t.Fatalf("LookupActiveForward(8080) = %+v, %v", rec, ok)
		}

		// Detach cleans up forwards and markers.
		r.term.Type(detach)
		end := r.end(done)
		if end.err != nil || !end.res.Detached {
			t.Fatalf("attach end = %+v, %v", end.res, end.err)
		}
		if _, ok := client.LookupActiveForward("box", id, 3000); ok {
			t.Error("forward marker for 3000 remained after detach")
		}
		if _, ok := client.LookupActiveForward("box", id, 8080); ok {
			t.Error("forward marker for 8080 remained after detach")
		}
		mu.Lock()
		gotCount := len(started)
		mu.Unlock()
		if gotCount != 2 {
			t.Errorf("started forwards = %d, want 2", gotCount)
		}
	})

	t.Run("forward_ports off skips forwarding", func(t *testing.T) {
		r := newAttachRun(t)
		r.ch.SSH = "dev@box"
		id := r.session("printf 'OFFREADY\\n'; exec sleep 60")

		var mu sync.Mutex
		started := 0
		restore := client.SetAttachPortHooksForTest(client.AttachPortHooks{
			PollInterval: 20 * time.Millisecond,
			InitialDelay: 0,
			Ports: func(context.Context, *client.Conn, string) ([]client.Port, error) {
				return []client.Port{{Port: 3000, Address: "127.0.0.1"}}, nil
			},
			StartForward: func(ctx context.Context, _ client.Host, _ client.ForwardPair) (chan struct{}, error) {
				mu.Lock()
				started++
				mu.Unlock()
				done := make(chan struct{})
				go func() {
					<-ctx.Done()
					close(done)
				}()
				return done, nil
			},
		})
		t.Cleanup(restore)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		settings := client.DefaultSettings()
		settings.Sessions.ForwardPorts = api.ForwardPortsOff
		done := r.attach(ctx, id, settings)
		r.term.WaitFor("OFFREADY")
		time.Sleep(120 * time.Millisecond)

		r.term.Type(detach)
		end := r.end(done)
		if end.err != nil || !end.res.Detached {
			t.Fatalf("attach end = %+v, %v", end.res, end.err)
		}
		mu.Lock()
		got := started
		mu.Unlock()
		if got != 0 {
			t.Fatalf("started %d forwards with forward_ports = off", got)
		}
		if bytes.Contains(r.term.Output(), []byte("777;notify;")) {
			t.Errorf("unexpected OSC 777 notice with forward_ports = off: %q", r.term.Output())
		}
	})
}

func TestAttachWalledForwardsGrantAndRevoke(t *testing.T) {
	r := newAttachRun(t)
	r.ch.SSH = "dev@box"
	s, err := host.New(host.NewArgs{
		Name: "walled-auto",
		Cwd:  "~",
		Wall: "plain",
		Argv: []string{"/bin/sh", "-c", "printf 'WREADY\\n'; exec sleep 60"},
		Cols: 80,
		Rows: 24,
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

	var portsMu sync.Mutex
	currentPorts := []client.Port{
		{Port: port, Address: "127.0.0.1", Claimed: true},
		{Port: stalePort, Address: "127.0.0.1", Claimed: false, Granted: true},
	}

	var mu sync.Mutex
	var gotPairs []client.ForwardPair
	var stoppedPorts []int
	restore := client.SetAttachPortHooksForTest(client.AttachPortHooks{
		PollInterval: 25 * time.Millisecond,
		InitialDelay: 0,
		IsFree:       func(context.Context, int) bool { return true },
		Dial: func(ctx context.Context, h client.Host) (*client.Conn, error) {
			return client.Dial(ctx, h, false)
		},
		Ports: func(context.Context, *client.Conn, string) ([]client.Port, error) {
			portsMu.Lock()
			defer portsMu.Unlock()
			return slices.Clone(currentPorts), nil
		},
		StartForward: func(ctx context.Context, _ client.Host, pair client.ForwardPair) (chan struct{}, error) {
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
		},
	})
	t.Cleanup(restore)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := r.attach(ctx, s.ID, client.DefaultSettings())
	r.term.WaitFor("WREADY")

	wantNotice := "\x1b]777;notify;" + brand.DisplayName + " · box;" + strconv.Itoa(port) + " → http://127.0.0.1:" + strconv.Itoa(port) + "\x1b\\"
	r.term.WaitFor(wantNotice)

	wantSock := paths.PortSocket(s.ID, port)
	mu.Lock()
	pair := gotPairs[0]
	mu.Unlock()
	if pair.Local != port || pair.Remote != port || pair.RemoteSocket != wantSock {
		t.Fatalf("walled forward pair = %+v, want socket %q", pair, wantSock)
	}
	if _, err := os.Stat(wantSock); err != nil {
		t.Fatalf("expected granted port socket %s while attached: %v", wantSock, err)
	}

	// Simulate the guest server stopping while supervisor still lists Granted=true.
	portsMu.Lock()
	currentPorts = []client.Port{{Port: port, Address: "127.0.0.1", Claimed: false, Granted: true}}
	portsMu.Unlock()
	hosttest.WaitFor(t, 5*time.Second, "stopped walled port revoked while attached", func() bool {
		mu.Lock()
		cancelled := slices.Contains(stoppedPorts, port)
		mu.Unlock()
		_, statErr := os.Stat(wantSock)
		return cancelled && os.IsNotExist(statErr)
	})

	r.term.Type(detach)
	end := r.end(done)
	if end.err != nil || !end.res.Detached {
		t.Fatalf("attach end = %+v, %v", end.res, end.err)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, p := range gotPairs {
		if p.Local == stalePort {
			t.Fatalf("stale un-claimed grant port %d should not have been forwarded: %+v", stalePort, gotPairs)
		}
	}
}
