package tui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	uv "github.com/charmbracelet/ultraviolet"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

// The golden screens are the same on every platform.
func init() { optKey = "alt" }

// now is the fixed clock of every test.
var now = time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)

// fakeHost is the state of one pretend host, shared by its connections.
type fakeHost struct {
	sessions   []client.Session
	info       client.HostInfo
	facts      api.HostFacts
	factsErr   error
	factsCalls int
	screens    map[string][]byte
	latency    time.Duration
	rtts       []time.Duration // when set, the round trips RoundTrip gives in turn
	pings      int             // calls to RoundTrip
	dialErr    error
	newErr     error
	// setupRepo is a repository with a setup script: a start there asks,
	// unless the user refused it, or trusted setupHash, the setup hash of
	// its scripts. An empty setupHash is an older helper, which sends no
	// hash.
	setupRepo, setupHash string
	// setupErr is the code of a start whose script cannot run, such as
	// setup_outside: every start fails with it, unless it skips the scripts.
	setupErr string
	// grantRepo, grantHash and grantAllow simulate a repository's
	// .<name>/sandbox.toml proposing network grants.
	grantRepo  string
	grantHash  string
	grantAllow []string
	grantNotes []string
	// missing is a folder that does not exist: a start there asks, unless
	// it says to make the folder.
	missing string
	// checks are the host's agent checks (guide_fake_test.go).
	checks []client.AgentCheck
	// resumeErr is what a resume says, if it fails.
	resumeErr error
	// debugErr is what a debug start says, if it fails (debug_test.go).
	debugErr error
	// folders are more folders that the host suggests (clean_test.go).
	folders []string
	// probedFloor overrides what ProbeWallFloor returns for unpinned hosts.
	probedFloor string
	// lastNew records the most recent NewArgs sent to this host.
	lastNew client.NewArgs
	// policySnap is the session policy snapshot served to the policy sheet.
	policySnap      map[string]api.PolicySnapshot
	policyErr       error
	policyHook      func(context.Context, string) (api.PolicySnapshot, error)
	policyActionErr error
	policyOldHelper bool
	policyLog       map[string][]api.PolicyLogEntry
	policyLogErr    error
	stopErr         error
}

// fakeBackend pretends to be SSH, the hosts and the terminal.
type fakeBackend struct {
	mu          sync.Mutex
	hosts       []client.Host
	defaultHost string
	state       map[string]*fakeHost
	conns       []*fakeConn
	dials       map[string]int
	calls       []string
	saved       [][]client.Host
	known       []string
	probe       client.Platform
	probeErr    error
	installed   bool
	attach      client.AttachResult
	attachErr   error
	attached    []client.AttachOptions
	blocked     *atomic.Int64 // goroutines waiting in Done
	mem         memory        // what the launcher remembers between runs
	saves       int
	secrets     map[string]api.Secret // a host's own secrets, for every start
	secretErr   error
	trust       map[string]client.SetupAnswers // answers about setup scripts, by host
	trustWarn   *client.UserError              // the answers' file did not parse
	grantTrust  map[string]client.GrantAnswers // answers about repository grants, by host
	grantWarn   *client.UserError              // grant-trust.json did not parse
	// rememberWarn is the warning of the next answer: the file did not
	// parse when the answer was kept.
	rememberWarn *client.UserError
	local        *fakeLocal // the guided setup's computer (guide_fake_test.go)
	// attachHook runs during each attach, with the lock held: what the
	// user does in the session.
	attachHook       func(client.AttachOptions)
	dialHook         func(context.Context, client.Host)
	doctorHook       func(context.Context, string)
	factsHook        func(context.Context, string)
	rememberLastHook func(host, id, name string)
	// deleted, when set, is what a delete says, for any session.
	deleted *client.DeleteResult
	// debugFile is the launcher's own debug file while its debug is on
	// (debug_test.go).
	debugFile string
	// bundleGate, when set, holds a bundle until it closes.
	bundleGate chan struct{}
	// loadGate, when set, holds LoadHosts until it closes, and loading
	// closes when LoadHosts waits there. loadCtx is the context that the
	// last LoadHosts got. saveGate, saving and saveCtx do the same for
	// SaveHost; removeGate, removing and removeCtx do the same for RemoveHost.
	loadGate, loading    chan struct{}
	loadCtx              context.Context
	saveGate, saving     chan struct{}
	saveCtx              context.Context
	removeGate, removing chan struct{}
	removeCtx            context.Context
	policyRulesAdded     []string
	policySaveErr        error
	sshConfigMissing     bool
	setupSSHErr          error
	openEditorRes        client.OpenEditorResult
	openEditorErr        error
	customSettings       *client.Settings
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{state: map[string]*fakeHost{}, dials: map[string]int{}, blocked: &atomic.Int64{}}
}

func (b *fakeBackend) record(format string, a ...any) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, fmt.Sprintf(format, a...))
}

func (b *fakeBackend) callList() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.calls...)
}

func (b *fakeBackend) LoadHosts(ctx context.Context) ([]client.Host, error) {
	b.mu.Lock()
	b.loadCtx = ctx
	b.mu.Unlock()
	if b.loadGate != nil {
		close(b.loading)
		<-b.loadGate
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]client.Host(nil), b.hosts...), nil
}

// SaveHost saves one host as the real backend does: nothing once ctx has ended.
func (b *fakeBackend) SaveHost(ctx context.Context, h client.Host) error {
	b.mu.Lock()
	b.saveCtx = ctx
	b.mu.Unlock()
	if b.saveGate != nil {
		close(b.saving)
		<-b.saveGate
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	replaced := false
	for i := range b.hosts {
		if b.hosts[i].Name == h.Name {
			b.hosts[i] = h
			replaced = true
			break
		}
	}
	if !replaced {
		b.hosts = append(b.hosts, h)
	}
	b.saved = append(b.saved, append([]client.Host(nil), b.hosts...))
	return nil
}

// RemoveHost removes one host as the real backend does: nothing once ctx has ended.
func (b *fakeBackend) RemoveHost(ctx context.Context, h client.Host) (engine.RemoveHostResult, error) {
	b.mu.Lock()
	b.removeCtx = ctx
	b.mu.Unlock()
	if b.removeGate != nil {
		close(b.removing)
		<-b.removeGate
	}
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
	if b.defaultHost != "" && !strings.EqualFold(b.defaultHost, client.HostAuto) {
		found := false
		for _, host := range b.hosts {
			if host.Name == b.defaultHost {
				found = true
				break
			}
		}
		if !found {
			b.defaultHost = ""
		}
	}
	b.saved = append(b.saved, append([]client.Host(nil), b.hosts...))
	return engine.RemoveHostResult{Host: h.Name, HostEntry: h, Action: "forgot", Forgot: true}, nil
}

func (b *fakeBackend) DefaultHost() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.defaultHost
}

func (b *fakeBackend) Settings() client.Settings {
	if b.customSettings != nil {
		return *b.customSettings
	}
	var s client.Settings
	s.UI.Motion = "off"
	s.Attach.DetachKey = "ctrl+\\"
	return s
}

func (b *fakeBackend) HelperVersion() string { return "0.1.0-test" }

func (b *fakeBackend) Dial(ctx context.Context, h client.Host) (Conn, error) {
	b.mu.Lock()
	hook := b.dialHook
	b.mu.Unlock()
	if hook != nil {
		hook(ctx, h)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.dials[h.Name]++
	st := b.state[h.Name]
	if st == nil {
		st = &fakeHost{}
		b.state[h.Name] = st
	}
	if st.dialErr != nil {
		return nil, st.dialErr
	}
	c := &fakeConn{be: b, name: h.Name, done: make(chan struct{})}
	b.conns = append(b.conns, c)
	return c, nil
}

// conn is the newest connection to a host.
func (b *fakeBackend) conn(name string) *fakeConn {
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := len(b.conns) - 1; i >= 0; i-- {
		if b.conns[i].name == name {
			return b.conns[i]
		}
	}
	return nil
}

func (b *fakeBackend) Probe(context.Context, client.Host) (client.Platform, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.probe
	p.Installed = b.installed
	return p, b.probeErr
}

func (b *fakeBackend) Install(_ context.Context, h client.Host, _ client.Platform) error {
	b.record("install %s", h.Name)
	b.mu.Lock()
	b.installed = true
	if b.state[h.Name] == nil {
		b.state[h.Name] = &fakeHost{info: client.HostInfo{Distro: "Ubuntu 24.04", Arch: "arm64", CPUs: 2, MemTotal: 4 << 30,
			MemoryMax: 3116367872, Agents: map[string]string{"claude": "/usr/bin/claude", "shell": "/bin/bash"}}}
	}
	b.mu.Unlock()
	return nil
}

func (b *fakeBackend) HelperSize(p client.Platform) (int, bool) {
	return 9_400_000, p.OS == "linux"
}

func (b *fakeBackend) SSHConfigHosts() []string { return b.known }

func (b *fakeBackend) Memory() memory {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.mem
}

// Remember writes the sessions, as the real one does: never the last
// session.
func (b *fakeBackend) Remember(lists map[string]client.HostList) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.mem.Sessions == nil {
		b.mem.Sessions = map[string][]client.Session{}
	}
	if b.mem.Seen == nil {
		b.mem.Seen = map[string]time.Time{}
	}
	for h, l := range lists {
		b.mem.Sessions[h] = append([]client.Session(nil), l.Sessions...)
		b.mem.Seen[h] = l.At
	}
	b.saves++
}

func (b *fakeBackend) RememberLast(host, id, name string) {
	b.mu.Lock()
	b.mem.Last = &lastSession{Host: host, ID: id, Name: name}
	hook := b.rememberLastHook
	b.mu.Unlock()
	if hook != nil {
		hook(host, id, name)
	}
}

func (b *fakeBackend) Attach(_ context.Context, o client.AttachOptions) (client.AttachResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.attached = append(b.attached, o)
	if b.attachHook != nil {
		b.attachHook(o)
	}
	o.State.Key, o.State.Offset, o.State.Valid = o.Host.Name+"/"+o.Session, int64(100*len(b.attached)), true
	return b.attach, b.attachErr
}

func (b *fakeBackend) AddPolicyRule(_ context.Context, layerKind, layerName, action, target string) error {
	b.record("policy-config %s:%s %s %s", layerKind, layerName, action, target)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.policySaveErr != nil {
		return b.policySaveErr
	}
	b.policyRulesAdded = append(b.policyRulesAdded, fmt.Sprintf("%s:%s %s %s", layerKind, layerName, action, target))
	return nil
}

// fakeConn is one pretend bridge connection.
type fakeConn struct {
	be     *fakeBackend
	name   string
	done   chan struct{}
	mu     sync.Mutex
	waits  int64
	closed bool
}

func (c *fakeConn) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

func (c *fakeConn) host() *fakeHost {
	return c.be.state[c.name]
}

func (c *fakeConn) ProbeWallFloor(context.Context) (api.WallLevel, error) {
	c.be.mu.Lock()
	raw := c.host().probedFloor
	c.be.mu.Unlock()
	if raw == "" {
		return api.WallProcess, nil
	}
	return api.ParseLevel(raw)
}

func (c *fakeConn) Folders(_ context.Context, prefix string) (client.FoldersResult, error) {
	all := []string{"~/src/api/", "~/src/app/", "~/notes/"}
	c.be.mu.Lock()
	all = append(all, c.host().folders...)
	c.be.mu.Unlock()
	r := client.FoldersResult{Recent: []string{"~/src/app"}, Repos: []string{"~/src/api", "~/src/app"}}
	for _, p := range all {
		if prefix != "" && strings.HasPrefix(p, prefix) {
			r.Matches = append(r.Matches, p)
		}
	}
	return r, nil
}

func (c *fakeConn) Sessions(context.Context) ([]client.Session, error) {
	if c.isClosed() {
		return nil, client.ErrClosed
	}
	c.be.mu.Lock()
	defer c.be.mu.Unlock()
	return append([]client.Session(nil), c.host().sessions...), nil
}

func (c *fakeConn) NewSession(_ context.Context, a client.NewArgs) (*client.Session, error) {
	for k := range a.Secrets {
		c.be.record("new %s secret %s=%v", c.name, k, a.Secrets[k])
	}
	if len(a.Argv) > 0 {
		c.be.record("new %s agent=%s argv=%v cwd=%s name=%s worktree=%v size=%dx%d", c.name, a.Agent, a.Argv, a.Cwd, a.Name, a.Worktree, a.Cols, a.Rows)
	} else {
		c.be.record("new %s agent=%s cwd=%s name=%s worktree=%v size=%dx%d", c.name, a.Agent, a.Cwd, a.Name, a.Worktree, a.Cols, a.Rows)
	}
	if a.Setup != "" {
		c.be.record("new %s setup=%s", c.name, a.Setup)
	}
	if len(a.SetupHashes) > 0 {
		c.be.record("new %s setup_hashes=%v", c.name, a.SetupHashes)
	}
	if a.GrantHash != "" {
		c.be.record("new %s grant_hash=%s grant_answers=%v", c.name, a.GrantHash, a.GrantAnswers)
	}
	if a.MakeFolder {
		c.be.record("new %s mkdir %s", c.name, a.Cwd)
	}
	c.be.mu.Lock()
	defer c.be.mu.Unlock()
	h := c.host()
	h.lastNew = a
	if h.newErr != nil {
		return nil, h.newErr
	}
	if h.missing != "" && a.Cwd == h.missing && !a.MakeFolder {
		data, _ := json.Marshal(client.FolderQuestion{Folder: "/home/dev/" + strings.TrimPrefix(h.missing, "~/")})
		return nil, &client.UserError{Msg: "the folder does not exist", Code: api.CodeNoFolder, Data: data}
	}
	if h.grantRepo != "" && len(h.grantAllow) > 0 {
		matched := false
		if a.GrantHash != "" {
			if a.GrantHash == h.grantHash && len(a.GrantAnswers) >= len(h.grantAllow) {
				matched = true
				for _, target := range h.grantAllow {
					if _, ok := a.GrantAnswers[target]; !ok {
						matched = false
						break
					}
				}
			}
		} else if rec, ok := a.GrantTrust[h.grantRepo]; ok && rec.Hash == h.grantHash {
			matched = true
			for _, target := range h.grantAllow {
				if _, ok := rec.Answers[target]; !ok {
					matched = false
					break
				}
			}
		}
		if !matched {
			data, _ := json.Marshal(client.GrantQuestion{
				Repo:  h.grantRepo,
				File:  ".x/sandbox.toml",
				Hash:  h.grantHash,
				Allow: append([]string(nil), h.grantAllow...),
			})
			return nil, &client.UserError{Msg: "the repository proposes network grants", Code: api.CodeGrantQuestion, Data: data}
		}
	}
	// The order of the host: the override, a refusal, the trusted hash.
	run, known := a.SetupTrust[h.setupRepo]
	refused := known && !run
	if h.setupRepo != "" && a.Setup == "" && !refused && (h.setupHash == "" || a.SetupHashes[h.setupRepo] != h.setupHash) {
		data, _ := json.Marshal(client.SetupQuestion{Repo: h.setupRepo, Script: h.setupRepo + "/.setup", Hash: h.setupHash})
		return nil, &client.UserError{Msg: "the repository has a setup script", Code: api.CodeSetupTrust, Data: data}
	}
	if h.setupErr != "" && a.Setup != api.SetupSkip {
		return nil, &client.UserError{Msg: "the setup script of /home/dev/src/app, .x/setup, points outside the repository, so it cannot run",
			Hint: "Make .x/setup a file in the repository, or start with --no-setup.", Code: h.setupErr}
	}
	name := a.Name
	if name == "" {
		name = "app"
	}
	s := client.Session{ID: fmt.Sprintf("n%03d", len(h.sessions)+1), Name: name, Agent: a.Agent, Cwd: a.Cwd,
		State: api.StateStarting, Since: now, CreatedAt: now, Alive: true,
		PlacedBy: a.PlacedBy, PlaceReason: a.PlaceReason, Notes: append([]string(nil), h.grantNotes...)}
	if a.Wall != "" || a.Downgrade || a.WallFloor != "" || a.DowngradedFrom != "" {
		s.Wall = &api.WallInfo{
			Level:          a.Wall,
			Driver:         a.Wall,
			Floor:          a.WallFloor,
			DowngradedFrom: a.DowngradedFrom,
		}
	}
	if a.In != "" {
		for _, existing := range h.sessions {
			if existing.ID == a.In {
				s.SandboxOf = existing.ID
				if existing.SandboxOf != "" {
					s.SandboxOf = existing.SandboxOf
				}
				if s.Cwd == "" {
					s.Cwd = existing.Cwd
				}
				if s.Wall == nil && existing.Wall != nil {
					cp := *existing.Wall
					s.Wall = &cp
				}
				break
			}
		}
	}
	h.sessions = append(h.sessions, s)
	return &s, nil
}

// Resume starts a session's agent again: it works once more, with nothing
// of how it ended.
func (c *fakeConn) Resume(_ context.Context, a client.ResumeArgs) (*client.ResumeResult, error) {
	c.be.record("resume %s %s memory=%d secrets=%v", c.name, a.ID, a.MemoryMax, a.Secrets)
	c.be.mu.Lock()
	defer c.be.mu.Unlock()
	h := c.host()
	if h.resumeErr != nil {
		return nil, h.resumeErr
	}
	for i, s := range h.sessions {
		if s.ID == a.ID {
			s.State, s.Source, s.Since, s.Alive = api.StateWorking, "start", now, true
			s.Reason, s.Signal, s.ExitCode, s.OOM = "", "", nil, false
			h.sessions[i] = s
			return &client.ResumeResult{Session: s, Why: "resumed its own session"}, nil
		}
	}
	return nil, &client.UserError{Msg: "no session " + a.ID, Hint: "List sessions to find its ID."}
}

func (c *fakeConn) Stop(_ context.Context, id string) (*client.StopResult, error) {
	c.be.record("stop %s %s", c.name, id)
	c.be.mu.Lock()
	defer c.be.mu.Unlock()
	h := c.host()
	if h.stopErr != nil {
		return nil, h.stopErr
	}
	for i, s := range h.sessions {
		if s.ID == id {
			already := s.State == api.StateStopped
			s.State, s.Alive, s.Reason = api.StateStopped, false, "stopped by request"
			h.sessions[i] = s
			return &client.StopResult{Session: s, AlreadyStopped: already}, nil
		}
	}
	return nil, &client.UserError{Msg: "no session " + id, Hint: "List sessions to find its ID."}
}

func (c *fakeConn) Delete(_ context.Context, id string) (client.DeleteResult, error) {
	return c.deleteNamed(id, nil)
}

func (c *fakeConn) DeleteNamed(_ context.Context, id, name string) (client.DeleteResult, error) {
	return c.deleteNamed(id, &name)
}

func (c *fakeConn) deleteNamed(id string, want *string) (client.DeleteResult, error) {
	c.be.record("delete %s %s", c.name, id)
	c.be.mu.Lock()
	defer c.be.mu.Unlock()
	h := c.host()
	for i, s := range h.sessions {
		if s.ID == id {
			if want != nil && s.Name != *want {
				return client.DeleteResult{}, &client.UserError{Msg: "the session was renamed, so it was not deleted", Hint: "Refresh the list.", Code: "session_renamed"}
			}
			h.sessions = append(h.sessions[:i], h.sessions[i+1:]...)
			res := client.DeleteResult{Deleted: true}
			if s.Name == "api-tests" {
				res.Worktree = "kept the worktree ~/src/api-tests: it has uncommitted changes"
			}
			if c.be.deleted != nil {
				res = *c.be.deleted
			}
			return res, nil
		}
	}
	return client.DeleteResult{}, &client.UserError{Msg: "no session " + id, Hint: "Refresh the list."}
}

func (c *fakeConn) RenameSession(_ context.Context, id, name string) error {
	c.be.record("rename %s %s %s", c.name, id, name)
	c.be.mu.Lock()
	defer c.be.mu.Unlock()
	for i := range c.host().sessions {
		if c.host().sessions[i].ID == id {
			c.host().sessions[i].Name = name
		}
	}
	return nil
}

func (c *fakeConn) Doctor(ctx context.Context) (client.HostInfo, error) {
	c.be.mu.Lock()
	hook := c.be.doctorHook
	c.be.mu.Unlock()
	if hook != nil {
		hook(ctx, c.name)
	}
	if err := ctx.Err(); err != nil {
		return client.HostInfo{}, err
	}
	c.be.mu.Lock()
	defer c.be.mu.Unlock()
	return c.host().info, nil
}

func (c *fakeConn) Facts(ctx context.Context) (api.HostFacts, error) {
	c.be.mu.Lock()
	hook := c.be.factsHook
	c.be.mu.Unlock()
	if hook != nil {
		hook(ctx, c.name)
	}
	if err := ctx.Err(); err != nil {
		return api.HostFacts{}, err
	}
	c.be.mu.Lock()
	defer c.be.mu.Unlock()
	h := c.host()
	h.factsCalls++
	if h.factsErr != nil {
		return api.HostFacts{}, h.factsErr
	}
	return h.facts, nil
}

func (c *fakeConn) Peek(_ context.Context, id string, _ int) ([]byte, int, int, error) {
	c.be.mu.Lock()
	defer c.be.mu.Unlock()
	b, ok := c.host().screens[id]
	if !ok {
		return nil, 0, 0, errors.New("no screen kept")
	}
	return b, 100, 30, nil
}

func (c *fakeConn) Setup(context.Context) (client.SetupResult, error) {
	return client.SetupResult{Steps: []api.Check{
		{Name: "linger", OK: true, Detail: "on"},
		{Name: "terminfo", OK: true, Detail: "xterm-ghostty installed"},
	}}, nil
}

func (c *fakeConn) RoundTrip(context.Context) (time.Duration, error) {
	c.be.mu.Lock()
	defer c.be.mu.Unlock()
	h := c.host()
	h.pings++
	if len(h.rtts) > 0 {
		return h.rtts[(h.pings-1)%len(h.rtts)], nil
	}
	return h.latency, nil
}

func (c *fakeConn) PolicyList(ctx context.Context, id string) (api.PolicySnapshot, error) {
	c.be.mu.Lock()
	h := c.host()
	hook := h.policyHook
	old := h.policyOldHelper
	perr := h.policyErr
	var snap api.PolicySnapshot
	hasSnap := false
	if h.policySnap != nil {
		snap, hasSnap = h.policySnap[id]
	}
	c.be.mu.Unlock()
	if old {
		return api.PolicySnapshot{}, &client.UserError{
			Msg:  "the helper on " + c.name + " is too old for policy commands",
			Hint: "upgrade host",
			Code: "wall_helper_old",
		}
	}
	if hook != nil {
		return hook(ctx, id)
	}
	if perr != nil {
		return api.PolicySnapshot{}, perr
	}
	if hasSnap {
		return snap, nil
	}
	return api.PolicySnapshot{
		Version:      api.PolicySnapshotVersion,
		Revision:     1,
		Session:      c.name + "/" + id,
		Level:        api.LevelProcess,
		Preset:       api.DefaultSandboxPreset,
		Unknown:      "ask",
		RefusalLimit: api.HoldRefusalLimit,
	}, nil
}

func (c *fakeConn) PolicyAdd(ctx context.Context, a api.PolicyAddArgs) (api.PolicyRuleResult, error) {
	c.be.record("policy.add %s %s %s %s once=%v", c.name, a.ID, a.Action, a.Target, a.Once)
	snap, err := c.PolicyList(ctx, a.ID)
	if err != nil {
		return api.PolicyRuleResult{}, err
	}
	rule := api.PolicyRule{
		ID:        api.PolicyRuleID("session", "", a.Action, api.DefaultPolicyDoor, a.Target, ""),
		Action:    a.Action,
		Door:      api.DefaultPolicyDoor,
		Target:    a.Target,
		Layer:     "session",
		Removable: true,
	}
	snap.Revision++
	snap.Rules = append(snap.Rules, rule)
	c.be.mu.Lock()
	if c.host().policySnap == nil {
		c.host().policySnap = map[string]api.PolicySnapshot{}
	}
	c.host().policySnap[a.ID] = snap
	c.be.mu.Unlock()
	return api.PolicyRuleResult{Rule: rule, Snapshot: snap}, nil
}

func (c *fakeConn) PolicyRemove(_ context.Context, id, target string) (api.PolicySnapshot, error) {
	c.be.record("policy.rm %s %s %s", c.name, id, target)
	c.be.mu.Lock()
	defer c.be.mu.Unlock()
	h := c.host()
	if h.policyActionErr != nil {
		return api.PolicySnapshot{}, h.policyActionErr
	}
	snap := h.policySnap[id]
	out := make([]api.PolicyRule, 0, len(snap.Rules))
	for _, r := range snap.Rules {
		if r.ID == target || r.Target == target {
			continue
		}
		out = append(out, r)
	}
	snap.Rules = out
	snap.Revision++
	if h.policySnap == nil {
		h.policySnap = map[string]api.PolicySnapshot{}
	}
	h.policySnap[id] = snap
	return snap, nil
}

func (c *fakeConn) PolicyRefuse(_ context.Context, id, holdID string) (api.PolicySnapshot, error) {
	c.be.record("policy.refuse %s %s %s", c.name, id, holdID)
	c.be.mu.Lock()
	defer c.be.mu.Unlock()
	h := c.host()
	if h.policyActionErr != nil {
		return api.PolicySnapshot{}, h.policyActionErr
	}
	snap := h.policySnap[id]
	out := make([]api.HeldRequest, 0, len(snap.Held))
	for _, req := range snap.Held {
		if req.ID == holdID {
			continue
		}
		out = append(out, req)
	}
	snap.Held = out
	snap.Refusals++
	if snap.Refusals >= api.HoldRefusalLimit {
		snap.AskPaused = true
	}
	snap.Revision++
	if h.policySnap == nil {
		h.policySnap = map[string]api.PolicySnapshot{}
	}
	h.policySnap[id] = snap
	return snap, nil
}

func (c *fakeConn) AnswerHold(_ context.Context, id, holdID, action string) (api.PolicySnapshot, error) {
	c.be.record("hold.answer %s %s %s %s", c.name, id, holdID, action)
	c.be.mu.Lock()
	defer c.be.mu.Unlock()
	h := c.host()
	if h.policyActionErr != nil {
		return api.PolicySnapshot{}, h.policyActionErr
	}
	snap := h.policySnap[id]
	var answered *api.HeldRequest
	out := make([]api.HeldRequest, 0, len(snap.Held))
	for _, req := range snap.Held {
		if req.ID == holdID {
			cp := req
			answered = &cp
			continue
		}
		out = append(out, req)
	}
	snap.Held = out
	if answered != nil && action == "session" {
		target := formatRuleTargetForLayer(*answered)
		snap.Rules = append(snap.Rules, api.PolicyRule{
			ID:        api.PolicyRuleID("session", "", "allow", api.DefaultPolicyDoor, target, ""),
			Action:    "allow",
			Door:      api.DefaultPolicyDoor,
			Target:    target,
			Layer:     "session",
			Removable: true,
		})
	}
	snap.Revision++
	if h.policySnap == nil {
		h.policySnap = map[string]api.PolicySnapshot{}
	}
	h.policySnap[id] = snap
	return snap, nil
}

func (c *fakeConn) PolicyLog(_ context.Context, a api.PolicyLogArgs) (api.PolicyLogResult, error) {
	c.be.record("policy.log %s %s", c.name, a.ID)
	c.be.mu.Lock()
	defer c.be.mu.Unlock()
	h := c.host()
	if h.policyOldHelper {
		return api.PolicyLogResult{}, &client.UserError{
			Msg:  "the helper on " + c.name + " is too old for policy log",
			Hint: "upgrade host",
			Code: "wall_helper_old",
		}
	}
	if h.policyLogErr != nil {
		return api.PolicyLogResult{}, h.policyLogErr
	}
	entries := append([]api.PolicyLogEntry(nil), h.policyLog[a.ID]...)
	return api.PolicyLogResult{Session: a.ID, Entries: entries}, nil
}

// Done counts its callers as blocked, so the harness knows they wait.
func (c *fakeConn) Done() <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.waits++
		c.be.blocked.Add(1)
	}
	return c.done
}

func (c *fakeConn) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.closed = true
		c.be.blocked.Add(-c.waits)
		close(c.done)
	}
}

// Harness: runs the model the way Bubble Tea would, with fake time.

type timerMsg struct {
	d   time.Duration
	msg tea.Msg
}

type harness struct {
	t       *testing.T
	m       *Model
	be      *fakeBackend
	clock   time.Time
	results chan tea.Msg
	running atomic.Int64
	timers  []timerMsg
	quit    bool
	raw     []string // what the model wrote to the terminal itself
}

func newHarness(t *testing.T, be *fakeBackend, w, h int) *harness {
	t.Helper()
	hs := &harness{t: t, be: be, clock: now, results: make(chan tea.Msg, 4096)}
	m := New(context.Background(), be, Options{Now: func() time.Time { return hs.clock }})
	m.after = func(d time.Duration, msg tea.Msg) tea.Cmd {
		return func() tea.Msg { return timerMsg{d, msg} }
	}
	m.exec = func(c tea.ExecCommand, fn tea.ExecCallback) tea.Cmd {
		return func() tea.Msg { return fn(c.Run()) }
	}
	hs.m = m
	t.Cleanup(m.Close)
	hs.send(tea.WindowSizeMsg{Width: w, Height: h})
	hs.do(m.Init())
	return hs
}

// do runs cmd and everything it leads to, until only goroutines waiting
// for a connection to end are left.
func (hs *harness) do(cmd tea.Cmd) {
	hs.t.Helper()
	hs.start(cmd)
	deadline := time.Now().Add(5 * time.Second)
	for {
		select {
		case msg := <-hs.results:
			hs.deliver(msg)
			continue
		default:
		}
		if hs.running.Load() <= hs.be.blocked.Load() {
			// Settle once more, in case a waiter just woke.
			time.Sleep(2 * time.Millisecond)
			if len(hs.results) == 0 && hs.running.Load() <= hs.be.blocked.Load() {
				return
			}
			continue
		}
		if time.Now().After(deadline) {
			hs.t.Fatalf("commands did not settle: %d running, %d waiting", hs.running.Load(), hs.be.blocked.Load())
		}
		time.Sleep(time.Millisecond)
	}
}

func (hs *harness) start(cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	hs.running.Add(1)
	go func() {
		msg := cmd()
		hs.results <- msg
		hs.running.Add(-1)
	}()
}

func (hs *harness) deliver(msg tea.Msg) {
	switch msg := msg.(type) {
	case nil:
	case tea.BatchMsg:
		for _, c := range msg {
			hs.start(c)
		}
	case timerMsg:
		hs.timers = append(hs.timers, msg)
	case tea.QuitMsg:
		hs.quit = true
	case tea.RawMsg:
		hs.raw = append(hs.raw, fmt.Sprint(msg.Msg))
	default:
		_, cmd := hs.m.Update(msg)
		hs.start(cmd)
	}
}

// send delivers one message and settles.
func (hs *harness) send(msg tea.Msg) {
	hs.t.Helper()
	_, cmd := hs.m.Update(msg)
	hs.do(cmd)
}

// key presses keys by name, in order.
func (hs *harness) key(keys ...string) {
	hs.t.Helper()
	for _, k := range keys {
		hs.send(keyMsg(k))
	}
}

// typeText types each rune as a key press.
func (hs *harness) typeText(s string) {
	hs.t.Helper()
	for _, r := range s {
		hs.send(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
}

// fire delivers the pending timers whose message matches.
func (hs *harness) fire(match func(tea.Msg) bool) int {
	hs.t.Helper()
	var keep []timerMsg
	var due []timerMsg
	for _, t := range hs.timers {
		if match(t.msg) {
			due = append(due, t)
		} else {
			keep = append(keep, t)
		}
	}
	hs.timers = keep
	for _, t := range due {
		hs.send(t.msg)
	}
	return len(due)
}

func keyMsg(k string) tea.KeyPressMsg {
	special := map[string]tea.KeyPressMsg{
		"enter":      {Code: tea.KeyEnter},
		"ctrl+enter": {Code: tea.KeyEnter, Mod: tea.ModCtrl},
		"esc":        {Code: tea.KeyEscape},
		"tab":        {Code: tea.KeyTab},
		"shift+tab":  {Code: tea.KeyTab, Mod: tea.ModShift},
		"up":         {Code: tea.KeyUp},
		"down":       {Code: tea.KeyDown},
		"left":       {Code: tea.KeyLeft},
		"right":      {Code: tea.KeyRight},
		"backspace":  {Code: tea.KeyBackspace},
		"delete":     {Code: tea.KeyDelete},
		"space":      {Code: tea.KeySpace, Text: " "},
		"ctrl+c":     {Code: 'c', Mod: tea.ModCtrl},
		"ctrl+o":     {Code: 'o', Mod: tea.ModCtrl},
		"ctrl+r":     {Code: 'r', Mod: tea.ModCtrl},
		"ctrl+u":     {Code: 'u', Mod: tea.ModCtrl},
		"ctrl+f":     {Code: 'f', Mod: tea.ModCtrl},
		"alt+e":      {Code: 'e', Mod: tea.ModAlt},
	}
	if m, ok := special[k]; ok {
		return m
	}
	r := []rune(k)
	return tea.KeyPressMsg{Code: r[0], Text: k}
}

// Fixtures.

func ago(d time.Duration) time.Time { return now.Add(-d) }

func code(n int) *int { return &n }

// labBackend is three hosts: two online with sessions, one unreachable.
func labBackend() *fakeBackend {
	be := newFakeBackend()
	be.hosts = []client.Host{
		{Name: "atlas-dev", SSH: "atlas-dev", WallFloor: api.LevelProcess},
		{Name: "gcp-dev", SSH: "dev@203.0.113.7", SSHConfig: "~/src/infra/ssh/config", WallFloor: api.LevelProcess},
		{Name: "aws-gpu", SSH: "aws-gpu", WallFloor: api.LevelProcess},
	}
	be.state["atlas-dev"] = &fakeHost{
		latency: 9 * time.Millisecond,
		info: client.HostInfo{User: "dev", Distro: "Debian 13", Arch: "amd64", CPUs: 4, MemTotal: 8 << 30, DiskFree: 61 << 30,
			Version: "0.1.0", MemoryMax: 6551502848,
			Agents:        map[string]string{"claude": "/usr/local/bin/claude", "codex": "/usr/local/bin/codex", "opencode": "/usr/bin/opencode", "shell": "/usr/bin/zsh"},
			AgentVersions: map[string]string{"claude": "2.1.3", "codex": "0.46.0", "opencode": "1.0.12"}},
		sessions: []client.Session{
			{ID: "s5", Name: "docs-pass", Agent: "opencode", Cwd: "/home/dev/src/docs", State: api.StateExited, ExitCode: code(0), Since: ago(3 * time.Hour), CreatedAt: ago(5 * time.Hour)},
			{ID: "s2", Name: "notes", Agent: "shell", Cwd: "/home/dev", State: api.StateIdle, Since: ago(time.Hour), CreatedAt: ago(26 * time.Hour), Alive: true},
			{ID: "s3", Name: "api-tests", Agent: "codex", Cwd: "/home/dev/src/api", State: api.StateWorking, Since: ago(14 * time.Second), CreatedAt: ago(40 * time.Minute), Alive: true},
			{ID: "s4", Name: "auth-refactor", Agent: "claude", Cwd: "/home/dev/src/app", State: api.StateNeedsInput, Since: ago(2 * time.Minute), CreatedAt: ago(time.Hour),
				Alive: true, MemoryCurrent: 6549825126, MemoryMax: 8 << 30},
		},
		screens: map[string][]byte{
			"s4": []byte("\x1b[?1049h\x1b[2J\x1b[H\x1b[c" +
				"\x1b[1m✻ Welcome back\x1b[0m\r\n\r\n" +
				"> Refactor the auth module to use the new token store\r\n\r\n" +
				"\x1b[32m●\x1b[0m I'll start by reading the current implementation.\r\n\r\n" +
				"  Read internal/auth/store.go (212 lines)\r\n" +
				"  Read internal/auth/session.go (96 lines)\r\n\r\n" +
				"\x1b[33m●\x1b[0m Should I also migrate the old sessions table? (y/n)\r\n\r\n" +
				"> "),
			"s3": []byte("running 48 tests\r\n\x1b[32mok\x1b[0m  api/handlers  0.41s\r\n"),
		},
	}
	be.state["gcp-dev"] = &fakeHost{
		latency: 41 * time.Millisecond,
		info:    client.HostInfo{Distro: "Ubuntu 24.04", Arch: "amd64", CPUs: 8, MemTotal: 32 << 30, MemoryMax: 30431772672, Agents: map[string]string{"gemini": "/usr/bin/gemini", "shell": "/bin/bash"}},
		sessions: []client.Session{
			{ID: "g6", Name: "bench", Agent: "gemini", Cwd: "/srv/bench", State: api.StateWorking, Since: ago(5 * time.Minute), CreatedAt: ago(2 * time.Hour), Alive: true},
			{ID: "g2", Name: "scratch", Agent: "shell", Cwd: "/tmp", State: api.StateExited, ExitCode: code(1), Since: ago(50 * time.Hour), CreatedAt: ago(60 * time.Hour)},
		},
	}
	be.state["aws-gpu"] = &fakeHost{dialErr: &client.UserError{
		Msg:  "cannot reach aws-gpu: ssh: connect to host 198.51.100.4 port 22: Operation timed out",
		Hint: "ssh aws-gpu   (check that this works first)",
	}}
	return be
}

func uvDraw(c *lipgloss.Canvas, s string) { uv.NewStyledString(s).Draw(c, c.Bounds()) }
