package engine

import (
	"context"
	"errors"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

type fakeResumeConn struct {
	resumeFn   func(ctx context.Context, a client.ResumeArgs) (*client.ResumeResult, error)
	sessionsFn func(ctx context.Context) ([]client.Session, error)
}

func (c *fakeResumeConn) Resume(ctx context.Context, a client.ResumeArgs) (*client.ResumeResult, error) {
	return c.resumeFn(ctx, a)
}

func (c *fakeResumeConn) Sessions(ctx context.Context) ([]client.Session, error) {
	if c.sessionsFn == nil {
		return nil, nil
	}
	return c.sessionsFn(ctx)
}

func TestResumeSessionWithRaceRunning(t *testing.T) {
	st := client.NewStore(client.Roots{ConfigDir: t.TempDir()})
	eng := New(Deps{Store: st})

	runningRow := client.Session{ID: "s1", Name: "work", Agent: "claude", State: api.StateWorking, Alive: true}
	calls := 0
	conn := &fakeResumeConn{
		resumeFn: func(context.Context, client.ResumeArgs) (*client.ResumeResult, error) {
			calls++
			return nil, &client.UserError{Msg: "agent already runs", Code: "agent_running"}
		},
		sessionsFn: func(context.Context) ([]client.Session, error) {
			return []client.Session{runningRow}, nil
		},
	}

	out, err := eng.ResumeSessionWithRace(context.Background(), ResumeSessionRequest{
		Host:    client.Host{Name: "box"},
		Session: client.Session{ID: "s1", Name: "work", Agent: "claude", State: api.StateExited},
		Conn:    conn,
	})
	if err != nil {
		t.Fatalf("ResumeSessionWithRace err = %v, want nil", err)
	}
	if calls != 1 {
		t.Fatalf("Resume calls = %d, want 1", calls)
	}
	if out.Result != nil {
		t.Fatalf("out.Result = %+v, want nil when running", out.Result)
	}
	if out.Running == nil || out.Running.ID != "s1" || !out.Running.Alive {
		t.Fatalf("out.Running = %+v, want running s1", out.Running)
	}
}

func TestResumeSessionWithRaceRetriesOnceAndEndsOnSecondRefusal(t *testing.T) {
	st := client.NewStore(client.Roots{ConfigDir: t.TempDir()})
	eng := New(Deps{Store: st})

	endedRow := client.Session{ID: "s1", Name: "work", Agent: "claude", State: api.StateExited}

	t.Run("succeeds on retry", func(t *testing.T) {
		calls := 0
		conn := &fakeResumeConn{
			resumeFn: func(context.Context, client.ResumeArgs) (*client.ResumeResult, error) {
				calls++
				if calls == 1 {
					return nil, &client.UserError{Msg: "agent already runs", Code: "agent_running"}
				}
				return &client.ResumeResult{
					Session: client.Session{ID: "s1", Name: "work", State: api.StateWorking, Alive: true},
				}, nil
			},
			sessionsFn: func(context.Context) ([]client.Session, error) {
				return []client.Session{endedRow}, nil
			},
		}
		out, err := eng.ResumeSessionWithRace(context.Background(), ResumeSessionRequest{
			Host:    client.Host{Name: "box"},
			Session: endedRow,
			Conn:    conn,
		})
		if err != nil {
			t.Fatalf("retry err = %v, want nil", err)
		}
		if calls != 2 || out.Result == nil || out.Running != nil {
			t.Fatalf("calls=%d out=%+v, want 2 calls and Result", calls, out)
		}
	})

	t.Run("second refusal returns session_ended", func(t *testing.T) {
		calls := 0
		conn := &fakeResumeConn{
			resumeFn: func(context.Context, client.ResumeArgs) (*client.ResumeResult, error) {
				calls++
				return nil, &client.UserError{Msg: "agent already runs", Code: "agent_running"}
			},
			sessionsFn: func(context.Context) ([]client.Session, error) {
				return []client.Session{endedRow}, nil
			},
		}
		_, err := eng.ResumeSessionWithRace(context.Background(), ResumeSessionRequest{
			Host:    client.Host{Name: "box"},
			Session: endedRow,
			Conn:    conn,
		})
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Code != "session_ended" {
			t.Fatalf("second refusal err = %v, want session_ended", err)
		}
		if calls != 2 {
			t.Fatalf("Resume calls = %d, want 2", calls)
		}
	})
}

func TestResumeSessionClearsFetchedSecrets(t *testing.T) {
	st := client.NewStore(client.Roots{ConfigDir: t.TempDir()})
	eng := New(Deps{Store: st})

	host := client.Host{Name: "box", Trusted: true, Secrets: []string{"API_KEY"}}
	sess := client.Session{ID: "s1", Name: "work", Agent: "claude", Secrets: []string{"API_KEY"}, State: api.StateExited}

	t.Run("FetchSecrets map is cleared", func(t *testing.T) {
		var returned map[string]api.Secret
		var seenDuringRPC api.Secret
		conn := &fakeResumeConn{
			resumeFn: func(_ context.Context, a client.ResumeArgs) (*client.ResumeResult, error) {
				seenDuringRPC = a.Secrets["API_KEY"]
				return &client.ResumeResult{Session: sess}, nil
			},
		}
		_, err := eng.ResumeSession(context.Background(), ResumeSessionRequest{
			Host:    host,
			Session: sess,
			Conn:    conn,
			FetchSecrets: func(context.Context, client.Host, []string) (map[string]api.Secret, error) {
				returned = map[string]api.Secret{"API_KEY": "secret-val"}
				return returned, nil
			},
		})
		if err != nil {
			t.Fatalf("ResumeSession: %v", err)
		}
		if seenDuringRPC != "secret-val" {
			t.Fatalf("RPC saw secret %q, want secret-val", string(seenDuringRPC))
		}
		if len(returned) != 0 {
			t.Fatalf("fetched secrets map still holds %d entries after ResumeSession", len(returned))
		}
	})

	t.Run("FetchAttemptSecrets map is cleared", func(t *testing.T) {
		var returned map[string]api.Secret
		conn := &fakeResumeConn{
			resumeFn: func(context.Context, client.ResumeArgs) (*client.ResumeResult, error) {
				return &client.ResumeResult{Session: sess}, nil
			},
		}
		_, err := eng.ResumeSessionWithRace(context.Background(), ResumeSessionRequest{
			Host:    host,
			Session: sess,
			Conn:    conn,
			FetchAttemptSecrets: func(context.Context, *client.Host, client.Session) (map[string]api.Secret, error) {
				returned = map[string]api.Secret{"API_KEY": "attempt-secret"}
				return returned, nil
			},
		})
		if err != nil {
			t.Fatalf("ResumeSessionWithRace: %v", err)
		}
		if len(returned) != 0 {
			t.Fatalf("attempt secrets map still holds %d entries after ResumeSessionWithRace", len(returned))
		}
	})
}
