package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

func TestSessionDetailShowsForkedFrom(t *testing.T) {
	now := time.Now().UTC()
	h := &hostConn{
		host:   client.Host{Name: "box"},
		loaded: true,
		info:   &client.HostInfo{User: "dev"},
	}
	s := client.Session{
		ID:         "abcd2345",
		Name:       "auth-1",
		Agent:      "claude",
		Cwd:        "/work",
		State:      api.StateIdle,
		CreatedAt:  now,
		Since:      now,
		Alive:      true,
		ForkOf:     "srca2345",
		ForkOfName: "auth-fix",
		Wall:       &api.WallInfo{Level: api.LevelProcess, Driver: "process"},
	}
	m := &Model{
		activity: map[string]map[string]activity{},
	}
	line := m.sessionDetail(h, s, 120, false)
	if !strings.Contains(line, "forked from auth-fix") {
		t.Fatalf("sessionDetail = %q, want %q", line, "forked from auth-fix")
	}
}
