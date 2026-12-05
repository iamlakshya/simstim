package engine_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

type fakeSessionConn struct {
	calls       []client.NewArgs
	sessions    []client.Session
	checks      []api.AgentCheck
	probeCalls  int
	probeLevel  string
	onNew       func(call int, a client.NewArgs) (*client.Session, error)
	closed      bool
	hasSandbox  bool
	noSpawn     bool
	capProbeErr error
}

func (f *fakeSessionConn) NewSession(_ context.Context, a client.NewArgs) (*client.Session, error) {
	f.calls = append(f.calls, a)
	if f.onNew != nil {
		return f.onNew(len(f.calls), a)
	}
	id := "abcdefgh"
	if !api.ValidSessionID(id) {
		id = api.NewSessionID()
	}
	name := a.Name
	if name == "" {
		name = "sess"
	}
	return &client.Session{
		ID:    id,
		Name:  name,
		Agent: a.Agent,
		Cwd:   a.Cwd,
		Alive: true,
	}, nil
}

func (f *fakeSessionConn) Sessions(context.Context) ([]client.Session, error) {
	return slices.Clone(f.sessions), nil
}

func (f *fakeSessionConn) AgentChecks(context.Context) ([]api.AgentCheck, error) {
	return slices.Clone(f.checks), nil
}

func (f *fakeSessionConn) HasFeature(feat string) bool {
	if feat == "spawn" {
		return !f.noSpawn
	}
	return feat == "sandbox" && f.hasSandbox
}

func (f *fakeSessionConn) CapProbe(context.Context, string) (api.CapProbe, error) {
	f.probeCalls++
	if f.capProbeErr != nil {
		return api.CapProbe{}, f.capProbeErr
	}
	lvl := f.probeLevel
	if lvl == "" {
		lvl = api.LevelProcess
	}
	return api.CapProbe{
		Walls: []api.WallProbe{
			{Driver: lvl, Level: lvl, OK: true},
		},
	}, nil
}

func (f *fakeSessionConn) Close() { f.closed = true }

func newTestStore(t *testing.T, configTOML string) *client.Store {
	t.Helper()
	root := t.TempDir()
	cfgDir := filepath.Join(root, "config")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if configTOML != "" {
		if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(configTOML), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return client.NewStore(client.Roots{
		ConfigDir:  cfgDir,
		CacheDir:   filepath.Join(root, "cache"),
		StateDir:   filepath.Join(root, "state"),
		HomeDir:    filepath.Join(root, "home"),
		RuntimeDir: filepath.Join(root, "run"),
		LookupEnv: func(k string) (string, bool) {
			if k == "FROM_STORE_ENV" {
				return "store-val", true
			}
			return "", false
		},
	})
}

func questionUserError(code string, payload any) error {
	b, _ := json.Marshal(payload)
	return &client.UserError{
		Msg:  code,
		Code: code,
		Data: b,
	}
}
