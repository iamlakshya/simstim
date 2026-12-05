package client_test

import (
	"errors"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

func TestParseWaitTarget(t *testing.T) {
	for _, raw := range []string{"idle", "IDLE", " needs_input ", "ended", "running"} {
		got, err := client.ParseWaitTarget(raw, "--until")
		if err != nil {
			t.Fatalf("ParseWaitTarget(%q) error = %v", raw, err)
		}
		if got == "" {
			t.Fatalf("ParseWaitTarget(%q) returned empty", raw)
		}
	}
	_, err := client.ParseWaitTarget("sleeping", "--until")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Kind != client.KindUsage || ue.Code != "bad_value" || ue.Hint == "" {
		t.Fatalf("ParseWaitTarget(sleeping) = %#v, want KindUsage bad_value with hint", err)
	}
}

func TestSessionAndEventMatchesWaitTarget(t *testing.T) {
	cases := []struct {
		target string
		s      client.Session
		want   bool
	}{
		{client.WaitIdle, client.Session{Alive: true, State: api.StateIdle}, true},
		{client.WaitIdle, client.Session{Alive: true, State: api.StateWorking}, false},
		{client.WaitIdle, client.Session{Alive: false, State: api.StateIdle}, false},
		{client.WaitNeedsInput, client.Session{Alive: true, State: api.StateNeedsInput}, true},
		{client.WaitNeedsInput, client.Session{Alive: true, State: api.StateIdle}, false},
		{client.WaitEnded, client.Session{Alive: false, State: api.StateExited}, true},
		{client.WaitEnded, client.Session{Alive: true, State: api.StateErrored}, true},
		{client.WaitEnded, client.Session{Alive: false, State: api.StateStopped}, true},
		{client.WaitEnded, client.Session{Alive: false, State: api.StateLost}, true},
		{client.WaitEnded, client.Session{Alive: true, State: api.StateWorking}, false},
		{client.WaitRunning, client.Session{Alive: true, State: api.StateWorking}, true},
		{client.WaitRunning, client.Session{Alive: true, State: api.StateIdle}, true},
		{client.WaitRunning, client.Session{Alive: true, State: api.StateNeedsInput}, true},
		{client.WaitRunning, client.Session{Alive: true, State: api.StateStarting}, false},
		{client.WaitRunning, client.Session{Alive: false, State: api.StateStopped}, false},
	}
	for _, tc := range cases {
		if got := client.SessionMatchesWaitTarget(tc.s, tc.target); got != tc.want {
			t.Errorf("SessionMatchesWaitTarget(%+v, %q) = %v, want %v", tc.s, tc.target, got, tc.want)
		}
	}

	evCases := []struct {
		target string
		ev     api.WatchEvent
		want   bool
	}{
		{client.WaitIdle, api.WatchEvent{Event: api.EventStateChanged, State: api.StateIdle}, true},
		{client.WaitIdle, api.WatchEvent{Event: api.EventTurnDone}, true},
		{client.WaitIdle, api.WatchEvent{Event: api.EventStateChanged, State: api.StateWorking}, false},
		{client.WaitNeedsInput, api.WatchEvent{Event: api.EventNeedsInput}, true},
		{client.WaitNeedsInput, api.WatchEvent{Event: api.EventEgressHeld}, true},
		{client.WaitNeedsInput, api.WatchEvent{Event: api.EventStateChanged, State: api.StateNeedsInput}, true},
		{client.WaitEnded, api.WatchEvent{Event: api.EventEnded}, true},
		{client.WaitEnded, api.WatchEvent{Event: api.EventSandboxStopped}, true},
		{client.WaitEnded, api.WatchEvent{Event: api.EventSandboxError}, true},
		{client.WaitEnded, api.WatchEvent{Event: api.EventStateChanged, State: api.StateExited}, true},
		{client.WaitRunning, api.WatchEvent{Event: api.EventSandboxReady}, true},
		{client.WaitRunning, api.WatchEvent{Event: api.EventStateChanged, State: api.StateWorking}, true},
		{client.WaitRunning, api.WatchEvent{Event: api.EventEnded}, false},
	}
	for _, tc := range evCases {
		if got := client.EventMatchesWaitTarget(tc.ev, tc.target); got != tc.want {
			t.Errorf("EventMatchesWaitTarget(%+v, %q) = %v, want %v", tc.ev, tc.target, got, tc.want)
		}
	}
}
