package tui

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

// Demo mode shows the launcher with sample hosts and sessions. Nothing
// connects anywhere. It lets people try the screens before they add a host,
// and it is how the screenshots in the README are made.

// RunDemo opens the launcher on sample data. With empty, it shows the
// first-run screen instead.
func RunDemo(ctx context.Context, empty bool) error {
	return RunDemoWith(ctx, empty, Options{})
}

// RunDemoWith opens the launcher on sample data with the supplied options.
func RunDemoWith(ctx context.Context, empty bool, o Options) error {
	return runDemoWith(ctx, empty, o)
}

func runDemoWith(ctx context.Context, empty bool, o Options) error {
	return runNamed(ctx, newDemoBackend(empty), o, "the demo", brand.Name+" help demo (shows how to try the demo)")
}

type demoBackend struct {
	mu       sync.Mutex
	hosts    []client.Host
	sessions map[string][]client.Session
	offline  map[string]bool
}

func newDemoBackend(empty bool) *demoBackend {
	b := &demoBackend{sessions: map[string][]client.Session{}, offline: map[string]bool{"hetzner-box": true}}
	if empty {
		return b
	}
	now := time.Now()
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	b.hosts = []client.Host{
		{Name: "homelab", SSH: "homelab", WallFloor: api.LevelProcess, Labels: map[string]string{"provider": "proxmox"}},
		{Name: "gcp-dev", SSH: "gcp-dev", WallFloor: api.LevelProcess, Labels: map[string]string{"provider": "gcp"}},
		{Name: "hetzner-box", SSH: "hetzner-box", WallFloor: api.LevelProcess},
	}
	b.sessions["homelab"] = []client.Session{
		{ID: "k2v7m4qa", Name: "auth-refactor", Agent: "claude", Cwd: "/home/me/src/app", State: "needs_input", Source: "screen:permission_prompt",
			Reason: "Do you want to proceed?", CreatedAt: ago(2 * time.Minute), Since: ago(40 * time.Second), Alive: true,
			MemoryCurrent: 612 << 20, MemoryMax: 8 << 30, Cols: 120, Rows: 34},
		{ID: "p9x3hdte", Name: "api-tests", Agent: "codex", Cwd: "/home/me/src/api", State: "working", Source: "screen:esc_to_interrupt",
			CreatedAt: ago(14 * time.Second), Since: ago(5 * time.Second), Alive: true, MemoryCurrent: 140 << 20, MemoryMax: 8 << 30, Cols: 120, Rows: 34},
		{ID: "w5c8n2rb", Name: "docs-site", Agent: "opencode", Cwd: "/home/me/src/docs", State: "idle", Source: "quiet",
			CreatedAt: ago(time.Hour), Since: ago(20 * time.Minute), Alive: true, MemoryCurrent: 380 << 20, MemoryMax: 8 << 30, Cols: 120, Rows: 34},
		{ID: "j6r4y7uf", Name: "notes", Agent: "shell", Cwd: "/home/me", State: "exited", CreatedAt: ago(3 * time.Hour), Since: ago(2 * time.Hour),
			ExitCode: new(int), Alive: true, Cols: 120, Rows: 34},
	}
	b.sessions["gcp-dev"] = []client.Session{
		{ID: "t3f8a1zk", Name: "data-pipeline", Agent: "gemini", Cwd: "/home/me/pipeline", State: "working", Source: "hook",
			CreatedAt: ago(26 * time.Minute), Since: ago(3 * time.Second), Alive: true, MemoryCurrent: 290 << 20, MemoryMax: 6 << 30, Cols: 120, Rows: 34},
		// The memory cap stopped this agent. Its holder still answers.
		{ID: "m8d2c6vx", Name: "big-import", Agent: "claude", Cwd: "/home/me/data", State: "errored", Source: "process", Reason: "oom",
			OOM: true, Signal: "killed", ExitCode: new(137), CreatedAt: ago(50 * time.Minute), Since: ago(12 * time.Minute), Alive: true,
			MemoryCurrent: 1 << 30, MemoryMax: 6 << 30, Cols: 120, Rows: 34},
	}
	return b
}

func (b *demoBackend) LoadHosts(context.Context) ([]client.Host, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]client.Host(nil), b.hosts...), nil
}

func (b *demoBackend) SaveHost(ctx context.Context, h client.Host) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := range b.hosts {
		if b.hosts[i].Name == h.Name {
			b.hosts[i] = h
			return nil
		}
	}
	b.hosts = append(b.hosts, h)
	return nil
}

func (b *demoBackend) RemoveHost(ctx context.Context, h client.Host) (engine.RemoveHostResult, error) {
	if err := ctx.Err(); err != nil {
		return engine.RemoveHostResult{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]client.Host, 0, len(b.hosts))
	for _, x := range b.hosts {
		if x.Name != h.Name {
			out = append(out, x)
		}
	}
	b.hosts = out
	return engine.RemoveHostResult{Host: h.Name, HostEntry: h, Action: "forgot", Forgot: true}, nil
}

func (b *demoBackend) DefaultHost() string { return "" }

func (b *demoBackend) Settings() client.Settings {
	s, _ := b.LoadSettings()
	return s
}

func (b *demoBackend) LoadSettings() (client.Settings, string) {
	s, warn := client.LoadSettingsChecked()
	s.Keymap = nil
	return s, warn
}

func (b *demoBackend) HelperVersion() string { return "0.1.0" }

// The demo forgets: it starts the same way every time.
func (b *demoBackend) Memory() memory                          { return memory{} }
func (b *demoBackend) Remember(map[string]client.HostList)     {}
func (b *demoBackend) RememberLast(string, string, string)     {}
func (b *demoBackend) SetupAnswers(string) client.SetupAnswers { return client.SetupAnswers{} }
func (b *demoBackend) RememberSetup(ctx context.Context, _, _ string, _ bool, _ string) (*client.UserError, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, nil
}
func (b *demoBackend) GrantAnswers(string) client.GrantAnswers { return client.GrantAnswers{} }
func (b *demoBackend) RememberGrants(ctx context.Context, _, _, _ string, _ map[string]bool) (*client.UserError, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, nil
}
func (b *demoBackend) Secrets(context.Context, client.Host) (map[string]api.Secret, error) {
	return nil, nil
}

func (b *demoBackend) SessionSecrets(context.Context, client.Host, []string) (map[string]api.Secret, error) {
	return nil, nil
}

func (b *demoBackend) Dial(_ context.Context, h client.Host) (Conn, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.offline[h.Name] {
		return nil, &client.UserError{Msg: "cannot reach " + h.Name + ": connection timed out", Hint: "ssh " + h.SSH, Code: "unreachable"}
	}
	return &demoConn{be: b, host: h.Name, done: make(chan struct{})}, nil
}

func (b *demoBackend) Probe(context.Context, client.Host) (client.Platform, error) {
	return client.Platform{OS: "linux", Arch: "amd64"}, nil
}

func demoWait(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func demoNoSuchSession() error {
	return &client.UserError{
		Msg:  "no such session",
		Hint: "Refresh the list.",
		Code: "session_not_found",
		Kind: client.KindNotFound,
	}
}

func (b *demoBackend) Install(ctx context.Context, _ client.Host, _ client.Platform) error {
	return demoWait(ctx, 600*time.Millisecond)
}

func (b *demoBackend) HelperSize(client.Platform) (int, bool) { return 6_400_000, true }

func (b *demoBackend) ApplyLockdown(ctx context.Context, targets []engine.LockdownTarget) (engine.LockdownResult, error) {
	if err := ctx.Err(); err != nil {
		return engine.LockdownResult{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	var res engine.LockdownResult
	for _, t := range targets {
		if b.offline[t.Name] {
			res.Unreached = append(res.Unreached, t.Name)
			continue
		}
		list := b.sessions[t.Name]
		for i := range list {
			if api.IsWalled(list[i].Wall) && list[i].Alive && !ended(list[i]) {
				list[i].Lockdown = true
				res.Updated++
			}
		}
		b.sessions[t.Name] = list
	}
	return res, nil
}

func (b *demoBackend) AddPolicyRule(ctx context.Context, _, _, _, _ string) error {
	return ctx.Err()
}

func (b *demoBackend) SSHConfigHosts() []string {
	return []string{"homelab", "gcp-dev", "hetzner-box", "work-vm", "pi"}
}

func (b *demoBackend) LoadSavedImages() (client.SavedImageIndex, error) {
	return client.SavedImageIndex{}, nil
}

type demoConn struct {
	be   *demoBackend
	host string
	done chan struct{}
	once sync.Once
}

func (c *demoConn) Sessions(context.Context) ([]client.Session, error) {
	c.be.mu.Lock()
	defer c.be.mu.Unlock()
	out := append([]client.Session(nil), c.be.sessions[c.host]...)
	now := time.Now()
	for i := range out {
		switch out[i].State {
		case "working":
			out[i].LastActivityAt = now // it keeps writing, so its trace is a wave
		case "needs_input":
			out[i].LastActivityAt = out[i].Since // it went quiet when it asked
		}
	}
	return out, nil
}

func (c *demoConn) NewSession(_ context.Context, a client.NewArgs) (*client.Session, error) {
	c.be.mu.Lock()
	defer c.be.mu.Unlock()
	name := a.Name
	if name == "" {
		parts := strings.Split(strings.TrimRight(a.Cwd, "/"), "/")
		name = parts[len(parts)-1]
	}
	s := client.Session{ID: api.NewSessionID(), Name: name, Agent: a.Agent, Cwd: a.Cwd, State: "working",
		CreatedAt: time.Now(), Since: time.Now(), Alive: true, Cols: a.Cols, Rows: a.Rows}
	c.be.sessions[c.host] = append(c.be.sessions[c.host], s)
	return &s, nil
}

// Resume starts a demo agent again: it works once more, with nothing of
// how it ended.
func (c *demoConn) Resume(_ context.Context, a client.ResumeArgs) (*client.ResumeResult, error) {
	c.be.mu.Lock()
	defer c.be.mu.Unlock()
	for i, s := range c.be.sessions[c.host] {
		if s.ID == a.ID {
			s.State, s.Since, s.Alive = "working", time.Now(), true
			s.Reason, s.Signal, s.ExitCode, s.OOM = "", "", nil, false
			c.be.sessions[c.host][i] = s
			return &client.ResumeResult{Session: s, Why: "resumed its own session"}, nil
		}
	}
	return nil, demoNoSuchSession()
}

func (c *demoConn) Delete(_ context.Context, id string) (client.DeleteResult, error) {
	return c.deleteNamed(id, nil)
}

func (c *demoConn) DeleteNamed(_ context.Context, id, name string) (client.DeleteResult, error) {
	return c.deleteNamed(id, &name)
}

func (c *demoConn) deleteNamed(id string, want *string) (client.DeleteResult, error) {
	c.be.mu.Lock()
	defer c.be.mu.Unlock()
	list := c.be.sessions[c.host]
	for i, s := range list {
		if s.ID == id {
			if want != nil && s.Name != *want {
				return client.DeleteResult{}, &client.UserError{Msg: "the session was renamed, so it was not deleted", Hint: "Refresh the list.", Code: "session_renamed"}
			}
			c.be.sessions[c.host] = append(list[:i:i], list[i+1:]...)
			return client.DeleteResult{Deleted: true}, nil
		}
	}
	return client.DeleteResult{}, demoNoSuchSession()
}

func (c *demoConn) RenameSession(_ context.Context, id, name string) error {
	c.be.mu.Lock()
	defer c.be.mu.Unlock()
	for i, s := range c.be.sessions[c.host] {
		if s.ID == id {
			c.be.sessions[c.host][i].Name = name
			return nil
		}
	}
	return demoNoSuchSession()
}

func (c *demoConn) Doctor(context.Context) (client.HostInfo, error) {
	return client.HostInfo{Hostname: c.host, User: "me", OS: "linux", Arch: "amd64", Distro: "Debian GNU/Linux 13 (trixie)", CPUs: 4,
		MemTotal: 16 << 30, DiskFree: 61 << 30, Version: "0.1.0", MemoryMax: 14282653696,
		Agents: map[string]string{"claude": "/home/me/.local/bin/claude", "codex": "/home/me/.local/bin/codex",
			"opencode": "/home/me/.opencode/bin/opencode", "gemini": "/usr/local/bin/gemini", "shell": "/bin/bash"},
		AgentVersions: map[string]string{"claude": "2.1.3", "codex": "0.46.0", "opencode": "1.0.12", "gemini": "0.9.0"}}, nil
}

func (c *demoConn) Facts(context.Context) (api.HostFacts, error) {
	return api.HostFacts{
		At:             time.Now().UTC(),
		OS:             "linux",
		Arch:           "amd64",
		Level:          api.LevelMicroVM,
		CPUs:           4,
		MemTotal:       16 << 30,
		MemForSessions: 14282653696,
		Room:           12 << 30,
		DiskFree:       61 << 30,
	}, nil
}

func (c *demoConn) Peek(_ context.Context, id string, _ int) ([]byte, int, int, error) {
	c.be.mu.Lock()
	defer c.be.mu.Unlock()
	for _, s := range c.be.sessions[c.host] {
		if s.ID == id {
			return []byte(demoScreen(s, 96, 22)), 96, 22, nil
		}
	}
	return nil, 0, 0, demoNoSuchSession()
}

func (c *demoConn) Setup(context.Context) (client.SetupResult, error) {
	return client.SetupResult{}, nil
}

func (c *demoConn) RoundTrip(context.Context) (time.Duration, error) {
	return map[string]time.Duration{"homelab": 4 * time.Millisecond, "gcp-dev": 38 * time.Millisecond}[c.host], nil
}

func (c *demoConn) Folders(_ context.Context, prefix string) (client.FoldersResult, error) {
	r := client.FoldersResult{Recent: []string{"~/src/app", "~/src/api"}, Repos: []string{"~/src/app", "~/src/api", "~/src/docs"}}
	for _, p := range []string{"~/src/api/", "~/src/app/", "~/src/docs/"} {
		if prefix != "" && strings.HasPrefix(p, prefix) {
			r.Matches = append(r.Matches, p)
		}
	}
	return r, nil
}

func (c *demoConn) Done() <-chan struct{} { return c.done }

func (c *demoConn) Close() { c.once.Do(func() { close(c.done) }) }

func (c *demoConn) PolicyList(_ context.Context, id string) (api.PolicySnapshot, error) {
	return api.PolicySnapshot{
		Version:      api.PolicySnapshotVersion,
		Revision:     1,
		Session:      c.host + "/" + id,
		Level:        api.LevelProcess,
		Preset:       "balanced",
		Unknown:      "ask",
		RefusalLimit: api.HoldRefusalLimit,
		Rules: []api.PolicyRule{
			{ID: "gdemo01", Action: "allow", Door: api.DefaultPolicyDoor, Target: "api.anthropic.com", Layer: "agent:claude"},
			{ID: "gdemo02", Action: "allow", Door: api.DefaultPolicyDoor, Target: "registry.npmjs.org", Layer: "preset:balanced"},
		},
	}, nil
}

func (c *demoConn) PolicyRemove(ctx context.Context, id, _ string) (api.PolicySnapshot, error) {
	return c.PolicyList(ctx, id)
}

func (c *demoConn) PolicyRefuse(ctx context.Context, id, _ string) (api.PolicySnapshot, error) {
	return c.PolicyList(ctx, id)
}

func (c *demoConn) AnswerHold(ctx context.Context, id, _, _ string) (api.PolicySnapshot, error) {
	return c.PolicyList(ctx, id)
}

func (c *demoConn) Stop(_ context.Context, id string) (*client.StopResult, error) {
	c.be.mu.Lock()
	defer c.be.mu.Unlock()
	for i, s := range c.be.sessions[c.host] {
		if s.ID == id {
			already := s.State == api.StateStopped
			s.State, s.Alive, s.Reason = api.StateStopped, false, "stopped by request"
			c.be.sessions[c.host][i] = s
			return &client.StopResult{Session: s, AlreadyStopped: already}, nil
		}
	}
	return nil, demoNoSuchSession()
}

func (c *demoConn) PolicyLog(_ context.Context, a api.PolicyLogArgs) (api.PolicyLogResult, error) {
	now := time.Now().UTC()
	return api.PolicyLogResult{
		Session: a.ID,
		Entries: []api.PolicyLogEntry{
			{Time: now.Add(-2 * time.Minute).Format(time.RFC3339), Event: "start", Door: "wall", Session: a.ID, Wall: api.LevelProcess, Driver: api.LevelProcess},
			{Time: now.Add(-time.Minute).Format(time.RFC3339), Event: "egress", Door: "model", Session: a.ID, Detail: `{"v":1,"kind":"net","host":"api.anthropic.com","port":443,"mode":"gateway","method":"POST","path":"/v1/messages","status":200,"rule":"agent:claude","secret":"ANTHROPIC_API_KEY","decision":"allow"}`},
			{Time: now.Add(-30 * time.Second).Format(time.RFC3339), Event: "egress", Door: "net", Session: a.ID, Detail: `{"v":1,"kind":"net","host":"169.254.169.254","port":80,"mode":"http","method":"GET","path":"/","status":403,"rule":"range","decision":"deny","why":"link-local and cloud metadata (RFC 3927)"}`},
		},
	}, nil
}

// demoTraces gives the sample sessions some recent output, so their traces
// show at once: steady bursts for the working ones, and for the one that
// asked a question, the work before it went quiet.
func (b *demoBackend) demoTraces(now time.Time) map[sessKey][]time.Time {
	out := map[sessKey][]time.Time{}
	b.mu.Lock()
	defer b.mu.Unlock()
	for host, list := range b.sessions {
		for _, s := range list {
			var ev []time.Time
			switch s.State {
			case "working":
				for t := 30 * time.Second; t > 0; t -= 2 * time.Second {
					if (t/(6*time.Second))%3 != 2 { // a pause now and then
						ev = append(ev, now.Add(-t))
					}
				}
			case "needs_input":
				for t := 30 * time.Second; t > 16*time.Second; t -= 2 * time.Second {
					ev = append(ev, now.Add(-t))
				}
			}
			out[sessKey{host, s.ID}] = ev
		}
	}
	return out
}
