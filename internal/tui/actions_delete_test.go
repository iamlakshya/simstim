package tui

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/provider"
)

type fakeSessionMachineProvider struct {
	name      string
	destroyed atomic.Bool
}

func (p *fakeSessionMachineProvider) Name() string { return p.name }
func (p *fakeSessionMachineProvider) Create(context.Context, provider.Request) (client.Host, error) {
	return client.Host{}, nil
}
func (p *fakeSessionMachineProvider) Open(client.Host) (client.Lifecycle, error) {
	return &fakeMachineLifecycle{p: p}, nil
}

type fakeMachineLifecycle struct{ p *fakeSessionMachineProvider }

func (*fakeMachineLifecycle) Status(context.Context) (string, error) {
	return client.MachineRunning, nil
}
func (*fakeMachineLifecycle) Start(context.Context) error { return nil }
func (*fakeMachineLifecycle) Stop(context.Context) error  { return nil }
func (l *fakeMachineLifecycle) Destroy(context.Context) error {
	l.p.destroyed.Store(true)
	return nil
}
func (*fakeMachineLifecycle) Transport(context.Context, bool) (client.Transport, error) {
	return nil, nil
}

func TestLauncherDeleteCleansFolderCacheAndSessionMachine(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(root, "cache"))

	st := client.DefaultStore()
	prov := &fakeSessionMachineProvider{name: "e2b"}
	eng := engine.New(engine.Deps{Store: st, Providers: []provider.Provider{prov}})

	hostCfg := client.Host{
		Name: "e2b-work",
		SSH:  "e2b-work",
		Machine: &client.Machine{
			Provider:  "e2b",
			ID:        "sbx-123",
			Session:   "work",
			SessionID: "aaaa1111",
		},
	}
	if err := st.SaveHost(context.Background(), hostCfg); err != nil {
		t.Fatalf("SaveHost: %v", err)
	}
	sess := client.Session{
		ID:    "aaaa1111",
		Name:  "work",
		Agent: "claude",
		Cwd:   "/work",
		State: "idle",
		Alive: true,
	}
	st.RememberSession(hostCfg.Name, sess)
	workDir := t.TempDir()
	if err := client.RememberFolderSession(client.FolderSession{
		Folder:    workDir,
		Agent:     "claude",
		Host:      hostCfg.Name,
		SessionID: sess.ID,
		Name:      sess.Name,
	}); err != nil {
		t.Fatalf("RememberFolderSession: %v", err)
	}

	be := newFakeBackend()
	be.hosts = []client.Host{hostCfg}
	be.state[hostCfg.Name] = &fakeHost{
		info:     client.HostInfo{OS: "linux", Arch: "amd64"},
		sessions: []client.Session{sess},
	}

	hs := &harness{t: t, be: be, clock: now, results: make(chan tea.Msg, 4096)}
	m := New(context.Background(), be, Options{Now: func() time.Time { return hs.clock }, Engine: eng})
	m.after = func(d time.Duration, msg tea.Msg) tea.Cmd { return func() tea.Msg { return timerMsg{d, msg} } }
	m.exec = func(c tea.ExecCommand, fn tea.ExecCallback) tea.Cmd { return func() tea.Msg { return fn(c.Run()) } }
	hs.m = m
	t.Cleanup(m.Close)
	hs.send(tea.WindowSizeMsg{Width: 100, Height: 30})
	hs.do(m.Init())

	hs.key("d", "enter")

	if !prov.destroyed.Load() {
		t.Fatal("expected per-session provider machine to be destroyed on launcher delete")
	}
	if hs.m.hostByName(hostCfg.Name) != nil {
		t.Fatal("expected destroyed per-session host to be removed from launcher host list")
	}
	if _, ok, err := client.LookupFolderSession(workDir, "claude", hostCfg.Name); err != nil || ok {
		t.Fatalf("expected folder-session mapping to be removed on launcher delete: ok=%v err=%v", ok, err)
	}
	if cache := st.LoadSessionCache(); len(cache.Sessions[hostCfg.Name]) != 0 {
		t.Fatalf("expected deleted session removed from session cache, got %+v", cache.Sessions[hostCfg.Name])
	}
	if hosts, err := st.LoadHosts(); err != nil || len(hosts) != 0 {
		t.Fatalf("expected per-session host forgotten from hosts.toml, got hosts=%+v err=%v", hosts, err)
	}
}
