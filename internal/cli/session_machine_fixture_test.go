package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
	"github.com/iamlakshya/simstim/internal/provider"
	"github.com/iamlakshya/simstim/internal/provider/e2b"
)

type fakeE2BMachine struct {
	id         string
	tr         *fakeE2BTransport
	state      string
	destroyErr error
	onDestroy  func()
	mu         sync.Mutex
	calls      []string
}

func (m *fakeE2BMachine) Status(context.Context) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, "status")
	return m.state, nil
}

func (m *fakeE2BMachine) Start(context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, "start")
	m.state = client.MachineRunning
	return nil
}

func (m *fakeE2BMachine) Stop(context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, "stop")
	m.state = client.MachineStopped
	return nil
}

func (m *fakeE2BMachine) Destroy(context.Context) error {
	m.mu.Lock()
	m.calls = append(m.calls, "destroy")
	err := m.destroyErr
	cb := m.onDestroy
	if err == nil {
		m.state = client.MachineMissing
	}
	m.mu.Unlock()
	if err != nil {
		return err
	}
	if cb != nil {
		cb()
	}
	return nil
}

func (m *fakeE2BMachine) Transport(context.Context, bool) (client.Transport, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, "transport")
	return m.tr, nil
}

func (m *fakeE2BMachine) stateNow() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state
}

func (m *fakeE2BMachine) setState(st string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state = st
}

// fakeE2BTransport wraps clienttest.Transport to capture stdin passed to
// `sudo -n /bin/sh -s`, return `__ROOT_STEP_DONE__`, and swap sandbox.probe
// after the root step applies.
type fakeE2BTransport struct {
	*clienttest.Transport
	mu         sync.Mutex
	rootCmds   []string
	rootStdins []string
	onRootStep func()
}

func (t *fakeE2BTransport) Run(ctx context.Context, remote string, stdin io.Reader) ([]byte, error) {
	if strings.HasPrefix(remote, "sudo -n /bin/sh -s") {
		var body string
		if stdin != nil {
			b, _ := io.ReadAll(stdin)
			body = string(b)
		}
		t.mu.Lock()
		t.rootCmds = append(t.rootCmds, remote)
		t.rootStdins = append(t.rootStdins, body)
		cb := t.onRootStep
		t.mu.Unlock()
		if cb != nil {
			cb()
		}
		return []byte("__ROOT_STEP_DONE__\n"), nil
	}
	return t.Transport.Run(ctx, remote, stdin)
}

type fakeE2BProvider struct {
	mu       sync.Mutex
	next     int
	reqs     []provider.Request
	machines map[string]*fakeE2BMachine
	onCreate func(idx int, req provider.Request, m *fakeE2BMachine) error
}

func newFakeE2BProvider(t *testing.T, onCreate func(idx int, req provider.Request, m *fakeE2BMachine) error) *fakeE2BProvider {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("TERM", "xterm-256color")

	fp := &fakeE2BProvider{
		machines: map[string]*fakeE2BMachine{},
		onCreate: onCreate,
	}
	oldProviders := providers
	next := make([]provider.Provider, len(providers))
	copy(next, providers)
	replaced := false
	for i, p := range next {
		if p.Name() == "e2b" {
			next[i] = fp
			replaced = true
		}
	}
	if !replaced {
		next = append(next, fp)
	}
	providers = next
	t.Cleanup(func() {
		providers = oldProviders
	})
	return fp
}

func (p *fakeE2BProvider) Name() string { return "e2b" }

func (p *fakeE2BProvider) Create(_ context.Context, req provider.Request) (client.Host, error) {
	p.mu.Lock()
	p.next++
	idx := p.next
	p.reqs = append(p.reqs, req)
	id := fmt.Sprintf("e2b-sb-%d", idx)
	tr := &fakeE2BTransport{
		Transport: &clienttest.Transport{
			Features: []string{"sandbox", api.FeaturePrepare, api.FeatureDrain, "secrets"},
			NewID:    fmt.Sprintf("abcd234%d", idx+1),
			Answers:  map[string]any{},
		},
	}
	m := &fakeE2BMachine{id: id, tr: tr, state: client.MachineRunning}
	p.machines[id] = m
	cb := p.onCreate
	p.mu.Unlock()

	if cb != nil {
		if err := cb(idx, req, m); err != nil {
			return client.Host{}, err
		}
	}
	tmpl := req.Template
	if tmpl == "" {
		tmpl = e2b.DefaultTemplate
	}
	return client.Host{
		Name: req.Name,
		Machine: &client.Machine{
			Provider:     "e2b",
			ID:           id,
			User:         "user",
			Template:     tmpl,
			TokenCommand: req.TokenCommand,
		},
	}, nil
}

func (p *fakeE2BProvider) Open(h client.Host) (client.Lifecycle, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	m := p.machines[h.Machine.ID]
	if m == nil {
		return nil, &client.UserError{Msg: "missing fake e2b machine " + h.Machine.ID, Code: "machine_gone"}
	}
	return m, nil
}

func gvisorProbe() api.CapProbe {
	return api.CapProbe{
		OS: "linux", Arch: "amd64", Kernel: "6.1.0",
		User: "user", UserNS: true, Seccomp: true, LandlockABI: 3,
		Sudo: true, SudoPasswordless: true,
		MemTotal: 4 << 30, MemForSessions: 3 << 30,
		Walls: []api.WallProbe{
			{Driver: "gvisor", Level: api.LevelGVisor, Version: "release-20261123.1", OK: true},
		},
	}
}

func processOnlyProbe() api.CapProbe {
	return api.CapProbe{
		OS: "linux", Arch: "amd64", Kernel: "6.1.0",
		User: "user", UserNS: true, Bwrap: true, Seccomp: true, LandlockABI: 3,
		Sudo: true, SudoPasswordless: true,
		MemTotal: 4 << 30, MemForSessions: 3 << 30,
		Walls: []api.WallProbe{
			{Driver: "process", Level: api.LevelProcess, Version: "0.11.0", OK: true},
		},
	}
}

func noneOnlyProbe() api.CapProbe {
	return api.CapProbe{
		OS: "linux", Arch: "amd64", Kernel: "6.1.0",
		User: "user", Sudo: true, SudoPasswordless: true,
		MemTotal: 4 << 30, MemForSessions: 3 << 30,
	}
}

func writeTestSettings(t *testing.T, body string) {
	t.Helper()
	dir := client.ConfigDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func runRootCLI(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	outR, outW, oerr := os.Pipe()
	if oerr != nil {
		t.Fatal(oerr)
	}
	errR, errW, eerr := os.Pipe()
	if eerr != nil {
		t.Fatal(eerr)
	}
	os.Stdout, os.Stderr = outW, errW
	cmd := Root()
	cmd.SetOut(outW)
	cmd.SetErr(errW)
	cmd.SetArgs(args)
	var outBuf, errBuf strings.Builder
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(&outBuf, outR)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(&errBuf, errR)
	}()
	err = cmd.Execute()
	_ = outW.Close()
	_ = errW.Close()
	wg.Wait()
	_ = outR.Close()
	_ = errR.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	return outBuf.String(), errBuf.String(), err
}
