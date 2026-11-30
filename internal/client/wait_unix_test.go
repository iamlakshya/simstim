//go:build !windows

package client_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
)

func TestWaitSessionLiveTransitionsTimeoutAndRemoval(t *testing.T) {
	h := hosttest.New(t)
	ch, _ := h.ClientHost("box")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	conn, err := client.Dial(ctx, ch, false)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	started, err := conn.NewSession(ctx, api.NewArgs{
		Name:      "waiter",
		Agent:     "shell",
		Argv:      []string{"/bin/sh", "-c", "exec sleep 60"},
		Cwd:       h.Home,
		Wall:      api.LevelNone,
		Downgrade: true,
	})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}

	// 1. Immediate match when already running.
	got, err := client.WaitSession(ctx, ch, conn, started.ID, client.WaitOptions{
		Target:  client.WaitRunning,
		Timeout: 5 * time.Second,
	})
	if err != nil || got.ID != started.ID || !got.Alive {
		t.Fatalf("WaitSession(running) = (%+v, %v)", got, err)
	}

	// 2. Live event transition to needs_input.
	got, err = client.WaitSession(ctx, ch, conn, started.ID, client.WaitOptions{
		Target:  client.WaitNeedsInput,
		Timeout: 5 * time.Second,
		BeforeWait: func(context.Context) error {
			host.RecordWatchEvent(api.WatchEvent{
				Event:   api.EventNeedsInput,
				Session: started.ID,
				Name:    "waiter",
			})
			return nil
		},
	})
	if err != nil || got.ID != started.ID {
		t.Fatalf("WaitSession(needs_input) = (%+v, %v)", got, err)
	}

	// 3. Timeout returns KindTimeout (code wait_timeout).
	_, err = client.WaitSession(ctx, ch, conn, started.ID, client.WaitOptions{
		Target:  client.WaitEnded,
		Timeout: 150 * time.Millisecond,
	})
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Kind != client.KindTimeout || ue.Code != "wait_timeout" {
		t.Fatalf("WaitSession(timeout) = %#v, want KindTimeout wait_timeout", err)
	}

	// 4. AfterSend requires a post-send event instead of returning on pre-send state.
	beforeCalled := make(chan struct{})
	doneCh := make(chan error, 1)
	go func() {
		_, werr := client.WaitSession(ctx, ch, conn, started.ID, client.WaitOptions{
			Target:    client.WaitIdle,
			Timeout:   5 * time.Second,
			AfterSend: true,
			BeforeWait: func(context.Context) error {
				close(beforeCalled)
				return nil
			},
		})
		doneCh <- werr
	}()
	<-beforeCalled
	select {
	case werr := <-doneCh:
		t.Fatalf("WaitSession(AfterSend) returned before post-send event: %v", werr)
	case <-time.After(150 * time.Millisecond):
	}
	host.RecordWatchEvent(api.WatchEvent{
		Event:   api.EventTurnDone,
		Session: started.ID,
		Name:    "waiter",
	})
	if werr := <-doneCh; werr != nil {
		t.Fatalf("WaitSession(AfterSend) failed after turn_done: %v", werr)
	}

	// 5. Removing the session while waiting exits immediately with KindNotFound.
	rmReady := make(chan struct{})
	rmDone := make(chan error, 1)
	go func() {
		_, werr := client.WaitSession(ctx, ch, conn, started.ID, client.WaitOptions{
			Target:  client.WaitEnded,
			Timeout: 5 * time.Second,
			BeforeWait: func(context.Context) error {
				close(rmReady)
				return nil
			},
		})
		rmDone <- werr
	}()
	<-rmReady
	time.Sleep(50 * time.Millisecond)
	if _, err := conn.Delete(ctx, started.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	err = <-rmDone
	if !errors.As(err, &ue) || ue.Kind != client.KindNotFound || ue.Code != "not_found" {
		t.Fatalf("WaitSession(removed) = %#v, want KindNotFound not_found", err)
	}
}
