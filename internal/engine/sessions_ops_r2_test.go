package engine

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

type preopenedOpsConn struct {
	features  map[string]bool
	peekData  []byte
	peekCols  int
	peekRows  int
	policy    api.PolicySnapshot
	policyErr error
	sentText  string
	sentEnter bool
	closed    bool
}

func (c *preopenedOpsConn) Close()                   { c.closed = true }
func (c *preopenedOpsConn) HasFeature(f string) bool { return c.features[f] }
func (c *preopenedOpsConn) NewSession(context.Context, client.NewArgs) (*client.Session, error) {
	return nil, errors.New("unused")
}
func (c *preopenedOpsConn) Peek(_ context.Context, _ string, _ int) ([]byte, int, int, error) {
	return c.peekData, c.peekCols, c.peekRows, nil
}
func (c *preopenedOpsConn) PolicyList(_ context.Context, _ string) (api.PolicySnapshot, error) {
	return c.policy, c.policyErr
}
func (c *preopenedOpsConn) SendText(_ context.Context, _, text string, enter bool) error {
	c.sentText = text
	c.sentEnter = enter
	return nil
}

func TestShowSessionIncludeScreenReturnsPolicyAndScreen(t *testing.T) {
	st := client.NewStore(client.Roots{ConfigDir: t.TempDir(), StateDir: t.TempDir(), CacheDir: t.TempDir()})
	eng := New(Deps{
		Store: st,
		RenderScreen: func(data []byte, _, _ int) []string {
			return []string{string(data)}
		},
	})
	h := client.Host{Name: "box"}
	sess := client.Session{
		ID:    "abcd2345",
		Name:  "web",
		State: api.StateWorking,
		Alive: true,
		Wall:  &api.WallInfo{Level: api.LevelProcess, Driver: "process", Preset: "balanced"},
	}
	conn := &preopenedOpsConn{
		features: map[string]bool{"peek": true, api.FeaturePolicy: true},
		peekData: []byte("hello screen"),
		peekCols: 80,
		peekRows: 24,
		policy: api.PolicySnapshot{
			Preset: "balanced",
			Rules:  []api.PolicyRule{{Action: "allow", Target: "api.example.com:443", Layer: "preset"}},
		},
	}

	res, err := eng.ShowSession(context.Background(), ShowSessionRequest{
		IncludeScreen: true,
		Host:          &h,
		Conn:          conn,
		Target:        &sess,
	})
	if err != nil {
		t.Fatalf("ShowSession: %v", err)
	}
	if conn.closed {
		t.Fatal("ShowSession closed caller-owned Conn")
	}
	if res.Policy == nil || res.Policy.Preset != "balanced" {
		t.Fatalf("ShowSession Policy = %+v, want balanced snapshot", res.Policy)
	}
	if !slices.Equal(res.Screen, []string{"hello screen"}) {
		t.Fatalf("ShowSession Screen = %q, want [hello screen]", res.Screen)
	}
	obj := res.ToSchema()
	if obj.Policy == nil || obj.Policy.Preset != "balanced" {
		t.Fatalf("ToSchema Policy = %+v, want balanced", obj.Policy)
	}
	if !slices.Equal(obj.Screen, []string{"hello screen"}) {
		t.Fatalf("ToSchema Screen = %q, want [hello screen]", obj.Screen)
	}

	// PolicyList error is exposed via PolicyErr without failing ShowSession.
	conn.policyErr = errors.New("policy socket unavailable")
	res2, err := eng.ShowSession(context.Background(), ShowSessionRequest{
		Host:   &h,
		Conn:   conn,
		Target: &sess,
	})
	if err != nil {
		t.Fatalf("ShowSession with policy error failed: %v", err)
	}
	if res2.PolicyErr == nil {
		t.Fatal("ShowSession PolicyErr = nil, want policy error surfaced")
	}
}

func TestSendSessionPreopenedInvokesOnSentAndSupportsZeroTimeout(t *testing.T) {
	st := client.NewStore(client.Roots{ConfigDir: t.TempDir(), StateDir: t.TempDir(), CacheDir: t.TempDir()})
	eng := New(Deps{Store: st})
	h := client.Host{Name: "box"}
	sess := client.Session{ID: "abcd2345", Name: "web", State: api.StateWorking, Alive: true}
	conn := &preopenedOpsConn{}

	sentCount := 0
	var gotTimeout time.Duration
	res, err := eng.SendSession(context.Background(), SendSessionRequest{
		Host:       &h,
		Conn:       conn,
		Target:     &sess,
		Text:       "run tests",
		Wait:       "idle",
		Timeout:    0,
		TimeoutSet: true,
		OnSent: func(client.Host, client.Session) {
			sentCount++
		},
		WaitFunc: func(ctx context.Context, _ client.Host, _ *client.Conn, _ string, opts client.WaitOptions) (client.Session, error) {
			gotTimeout = opts.Timeout
			if err := opts.BeforeWait(ctx); err != nil {
				return client.Session{}, err
			}
			out := *opts.Initial
			out.State = api.StateIdle
			return out, nil
		},
	})
	if err != nil {
		t.Fatalf("SendSession: %v", err)
	}
	if conn.closed {
		t.Fatal("SendSession closed caller-owned Conn")
	}
	if conn.sentText != "run tests" || !conn.sentEnter || sentCount != 1 {
		t.Fatalf("SendText=(%q, enter=%v) OnSent=%d, want ('run tests', true, 1)", conn.sentText, conn.sentEnter, sentCount)
	}
	if gotTimeout != 0 {
		t.Fatalf("WaitOptions.Timeout = %v, want 0 (unlimited)", gotTimeout)
	}
	if res.Session.State != api.StateIdle {
		t.Fatalf("res.Session.State = %q, want idle", res.Session.State)
	}
}
