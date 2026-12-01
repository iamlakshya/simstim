// Package clienttest has fakes for tests of code that reaches hosts: a
// transport that serves a small bridge in the same process, and a machine
// whose lifecycle is kept in memory. Only tests import it.
package clienttest

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

// WriteScript writes an executable script at path, for a test to run as a
// fake program. Another process writes it, so this one never holds the
// file open for writing: a process that this one starts at that moment
// would keep the open file, and the script's exec would fail with "text
// file busy".
func WriteScript(t testing.TB, path, body string) {
	t.Helper()
	src := path + ".src"
	if err := os.WriteFile(src, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "cp", src, path).CombinedOutput(); err != nil {
		t.Fatalf("write the script %s: %v: %s", path, err, out)
	}
}

// Transport serves a fake bridge for Start, and answers the probe for Run.
type Transport struct {
	// Sessions is what the bridge's ls returns.
	Sessions []client.Session
	// Every, if set, makes the transport a client.KeepAliver.
	Every time.Duration
	// Agents is what the bridge's agents.check returns.
	Agents []api.AgentCheck
	// Answers, when set, are what the bridge returns for requests by their
	// op, such as "ports", in place of the answers above.
	Answers map[string]any
	// Features are the features that the bridge's hello offers.
	Features []string
	// Uname is what the probe's uname -sm prints: "Linux aarch64" when empty.
	Uname string
	// fail makes the bridge answer a request with an error, by its op.
	fail map[string]*proto.Error
	// NoHelper makes the probe answer as a host without the helper.
	NoHelper bool
	// OnRun, if set, gets each command that Run is given, before Run
	// answers it.
	OnRun func(remote string)
	// OnRequest, if set, gets the op of each request that reaches the
	// bridge, before the bridge answers it.
	OnRequest func(op string)
	// OnNew, if set, gets each decoded "new" request before the bridge answers it.
	OnNew func(api.NewArgs)
	// OnDrain, if set, gets each decoded "host.drain" request before the bridge answers it.
	OnDrain func(api.DrainArgs)
	// Fixes is what doctor.fix lists, and applies as done.
	Fixes []api.Fix
	// NewID, if set, is the session ID that "new" returns instead of "fake2".
	NewID string
	// NewIDs, if set, are popped in order for successive "new" requests.
	NewIDs []string

	mu       sync.Mutex
	remotes  []string
	pings    int
	requests []string
}

// Requests lists the ops of the requests that reached the bridge, in
// order.
func (t *Transport) Requests() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.requests...)
}

// Remotes lists the commands that Start and Run were given.
func (t *Transport) Remotes() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.remotes...)
}

// Fail makes the bridge answer every request of op with e, an error such
// as a host sends. A nil e answers op again.
func (t *Transport) Fail(op string, e *proto.Error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.fail == nil {
		t.fail = map[string]*proto.Error{}
	}
	t.fail[op] = e
}

// SetAgents changes what agents.check returns, as an install would.
func (t *Transport) SetAgents(a []api.AgentCheck) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.Agents = a
}

// SetSessions changes what ls returns.
func (t *Transport) SetSessions(s []client.Session) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.Sessions = s
}

// Pings counts the pings the bridge received.
func (t *Transport) Pings() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.pings
}

func (t *Transport) record(remote string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.remotes = append(t.remotes, remote)
}

// ReachHint is fixed.
func (t *Transport) ReachHint() string { return "check the fake" }

// Run answers the bootstrap probe as a Linux host with the helper installed,
// or without it when NoHelper is set, and takes an install.
func (t *Transport) Run(_ context.Context, remote string, stdin io.Reader) ([]byte, error) {
	t.record(remote)
	if t.OnRun != nil {
		t.OnRun(remote)
	}
	var stdinText string
	if stdin != nil {
		b, _ := io.ReadAll(stdin)
		stdinText = string(b)
	}
	switch {
	case strings.Contains(remote, "uname -sm") && t.NoHelper:
		return []byte("Linux aarch64\n"), nil
	case strings.Contains(remote, "uname -sm"):
		uname := t.Uname
		if uname == "" {
			uname = "Linux aarch64"
		}
		return []byte(uname + "\n__HELPER_PRESENT__\n"), nil
	case strings.Contains(remote, "echo __INSTALLED__"):
		return []byte("__INSTALLED__\n"), nil
	case strings.Contains(remote, "echo __ROOT_STEP_DONE__") || strings.Contains(stdinText, "echo __ROOT_STEP_DONE__"):
		return []byte("__ROOT_STEP_DONE__\n"), nil
	case strings.Contains(remote, " idle setup "):
		return []byte("powers off when idle\n"), nil
	}
	return nil, nil
}

// Start serves the fake bridge on the returned process's stdio.
func (t *Transport) Start(_ context.Context, remote string) (client.Proc, error) {
	t.record(remote)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	p := &pipeProc{in: inW, out: outR, done: make(chan struct{})}
	go func() {
		defer close(p.done)
		t.serve(inR, outW)
		_ = outW.Close()
		_ = inR.Close()
	}()
	return p, nil
}

// serve speaks just enough of the bridge's protocol: hello, ping, ls,
// setup, doctor, agents.check and doctor.fix.
func (t *Transport) serve(in io.Reader, out io.Writer) {
	r := bufio.NewReader(in)
	w := proto.NewWriter(out)
	f, err := proto.Read(r)
	if err != nil || f.Type != proto.THello {
		return
	}
	_ = w.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "bridge", Features: t.Features})
	for {
		f, err := proto.Read(r)
		if err != nil {
			return
		}
		switch f.Type {
		case proto.TPing:
			t.mu.Lock()
			t.pings++
			t.mu.Unlock()
			_ = w.Write(proto.TPong, nil)
		case proto.TRequest:
			var req proto.Request
			_ = json.Unmarshal(f.Payload, &req)
			t.mu.Lock()
			t.requests = append(t.requests, req.Op)
			t.mu.Unlock()
			if t.OnRequest != nil {
				t.OnRequest(req.Op)
			}
			_ = w.WriteJSON(proto.TResponse, t.answer(req))
		default:
			// The fake bridge answers pings and requests only.
		}
	}
}

func (t *Transport) answer(req proto.Request) proto.Response {
	if req.Op == "new" && t.OnNew != nil {
		var a api.NewArgs
		_ = json.Unmarshal(req.Args, &a)
		t.OnNew(a)
	}
	if req.Op == api.OpHostDrain && t.OnDrain != nil {
		var a api.DrainArgs
		_ = json.Unmarshal(req.Args, &a)
		t.OnDrain(a)
	}
	t.mu.Lock()
	fail := t.fail[req.Op]
	t.mu.Unlock()
	if fail != nil {
		return proto.Response{ID: req.ID, Error: fail}
	}
	var v any
	if a, ok := t.Answers[req.Op]; ok {
		b, _ := json.Marshal(a)
		return proto.Response{ID: req.ID, OK: true, Result: b}
	}
	switch req.Op {
	case "ls":
		t.mu.Lock()
		sessions := append([]client.Session(nil), t.Sessions...)
		t.mu.Unlock()
		if sessions == nil {
			sessions = []client.Session{}
		}
		v = sessions
	case "setup":
		v = api.SetupResult{Steps: []api.Check{{Name: "linger", OK: true, Detail: "already on"}}}
	case "doctor":
		v = api.HostInfo{Distro: "Fake Linux", CPUs: 2, MemTotal: 4 << 30, Agents: map[string]string{"shell": "/bin/sh"}}
	case "agents.check":
		t.mu.Lock()
		agents := append([]api.AgentCheck{}, t.Agents...)
		t.mu.Unlock()
		v = agents
	case "doctor.fix":
		var a api.FixArgs
		_ = json.Unmarshal(req.Args, &a)
		fixes := append([]api.Fix{}, t.Fixes...)
		for i := range fixes {
			fixes[i].Done = a.Apply
		}
		v = fixes
	case api.OpHostDrain:
		var a api.DrainArgs
		_ = json.Unmarshal(req.Args, &a)
		res := api.DrainResult{Draining: a.On, Reason: a.Reason}
		if a.On {
			now := time.Now().UTC()
			res.Since = &now
		}
		v = res
	case "new":
		// A session that runs nothing: the fake only says that it started.
		var a api.NewArgs
		_ = json.Unmarshal(req.Args, &a)
		t.mu.Lock()
		id := "fake2"
		switch {
		case len(t.NewIDs) > 0:
			id = t.NewIDs[0]
			t.NewIDs = t.NewIDs[1:]
		case t.NewID != "":
			id = t.NewID
		}
		t.mu.Unlock()
		v = api.SessionInfo{ID: id, Name: a.Name, Agent: a.Agent, State: api.StateStarting, Alive: true}
	default:
		return proto.Response{ID: req.ID, Error: &proto.Error{Code: "unknown_op", Message: "unknown request " + req.Op}}
	}
	b, _ := json.Marshal(v)
	return proto.Response{ID: req.ID, OK: true, Result: b}
}

type pipeProc struct {
	in   *io.PipeWriter
	out  *io.PipeReader
	done chan struct{}
}

func (p *pipeProc) Stdin() io.WriteCloser { return p.in }
func (p *pipeProc) Stdout() io.Reader     { return p.out }
func (p *pipeProc) Stderr() string        { return "" }
func (p *pipeProc) Wait() error           { <-p.done; return nil }
func (p *pipeProc) Kill() {
	_ = p.in.CloseWithError(errors.New("killed"))
	_ = p.out.CloseWithError(errors.New("killed"))
}

// KeepAliveTransport is a Transport that asks the client to ping.
type KeepAliveTransport struct{ *Transport }

// KeepAlive is the fake's ping period.
func (k KeepAliveTransport) KeepAlive() time.Duration { return k.Every }

// Machine is a fake machine: its state lives in memory, and every call is
// recorded.
type Machine struct {
	T client.Transport

	mu      sync.Mutex
	state   string
	calls   []string
	renewed []time.Duration
	// Busy and Idle are the leases, for LeasedMachine.
	Busy, Idle time.Duration
}

// NewMachine returns a machine in the given state.
func NewMachine(state string, t client.Transport) *Machine {
	return &Machine{state: state, T: t}
}

func (m *Machine) call(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, name)
}

// Calls lists the lifecycle calls so far, in order.
func (m *Machine) Calls() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.calls...)
}

// Renewed lists the leases asked for.
func (m *Machine) Renewed() []time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]time.Duration(nil), m.renewed...)
}

// SetState sets the state that Status reports.
func (m *Machine) SetState(s string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state = s
}

// Status reports the state.
func (m *Machine) Status(context.Context) (string, error) {
	m.call("status")
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state, nil
}

// Start makes it running.
func (m *Machine) Start(context.Context) error {
	m.call("start")
	m.SetState(client.MachineRunning)
	return nil
}

// Stop makes it stopped.
func (m *Machine) Stop(context.Context) error {
	m.call("stop")
	m.SetState(client.MachineStopped)
	return nil
}

// Destroy makes it missing.
func (m *Machine) Destroy(context.Context) error {
	m.call("destroy")
	m.SetState(client.MachineMissing)
	return nil
}

// Transport returns T.
func (m *Machine) Transport(context.Context, bool) (client.Transport, error) {
	m.call("transport")
	return m.T, nil
}

// LeasedMachine is a Machine that is also a client.Leaser.
type LeasedMachine struct{ *Machine }

// Renew records the lease.
func (l LeasedMachine) Renew(_ context.Context, d time.Duration) error {
	l.call("renew")
	l.mu.Lock()
	defer l.mu.Unlock()
	l.renewed = append(l.renewed, d)
	return nil
}

// Leases are Busy and Idle.
func (l LeasedMachine) Leases() (busy, idle time.Duration) { return l.Busy, l.Idle }
