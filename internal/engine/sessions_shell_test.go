package engine_test

import (
	"context"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

func TestOpenShellSession(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, "")
	eng := engine.New(engine.Deps{Store: store})
	h := client.Host{Name: "box", WallFloor: api.LevelProcess}

	walledTarget := client.Session{
		ID:   "aaaa1111",
		Wall: &api.WallInfo{Level: api.LevelProcess},
	}
	existingShell := client.Session{
		ID:        "bbbb2222",
		Agent:     "shell",
		Alive:     true,
		SandboxOf: "aaaa1111",
	}
	fc := &fakeSessionConn{sessions: []client.Session{walledTarget, existingShell}}
	res, err := eng.OpenShellSession(context.Background(), engine.OpenShellRequest{
		Host:         h,
		Conn:         fc,
		Target:       walledTarget,
		Terminal:     engine.Terminal{Cols: 100, Rows: 40},
		SkipRemember: true,
	}, nil)
	if err != nil || res.Created || res.Session.ID != "bbbb2222" {
		t.Fatalf("reuse shell: res=%+v err=%v", res, err)
	}

	res, err = eng.OpenShellSession(context.Background(), engine.OpenShellRequest{
		Host:         h,
		Conn:         fc,
		Target:       walledTarget,
		New:          true,
		Name:         "tests",
		Terminal:     engine.Terminal{Cols: 100, Rows: 40, Term: "xterm"},
		SkipRemember: true,
	}, nil)
	if err != nil || !res.Created || len(fc.calls) != 1 || fc.calls[0].In != "aaaa1111" || fc.calls[0].Name != "tests" {
		t.Fatalf("new walled shell: res=%+v err=%v calls=%+v", res, err, fc.calls)
	}

	unwalledTarget := client.Session{ID: "cccc3333", Cwd: "/srv/app"}
	res, err = eng.OpenShellSession(context.Background(), engine.OpenShellRequest{
		Host:         h,
		Conn:         fc,
		Target:       unwalledTarget,
		Terminal:     engine.Terminal{Cols: 80, Rows: 24, Term: "dumb"},
		SkipRemember: true,
	}, nil)
	if err != nil || !res.Created || len(fc.calls) != 2 || fc.calls[1].Wall != api.LevelNone || !strings.HasPrefix(fc.calls[1].Cwd, "/srv/app") {
		t.Fatalf("unwalled shell: res=%+v err=%v calls=%+v", res, err, fc.calls)
	}
}
