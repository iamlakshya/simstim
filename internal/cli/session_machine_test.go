package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/provider"
	"github.com/iamlakshya/simstim/internal/provider/e2b"
	"github.com/iamlakshya/simstim/internal/schema"
)

type fakeE2BMachine struct {
	id         string
	tr         *fakeE2BTransport
	state      string
	destroyErr error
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
	defer m.mu.Unlock()
	m.calls = append(m.calls, "destroy")
	if m.destroyErr != nil {
		return m.destroyErr
	}
	m.state = client.MachineMissing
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
			Features: []string{"sandbox", api.FeaturePrepare, "secrets"},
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

func TestNewMachineProviderAndFlagErrors(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	_, _, err := runRootCLI(t, "new", "--machine", "lima", "--detach")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "machine_provider" || ue.Kind != client.KindUsage {
		t.Fatalf("lima err = %#v, want machine_provider usage error", err)
	}
	if ue.Msg != "lima cannot make a machine for each session. Only e2b can." {
		t.Errorf("msg = %q", ue.Msg)
	}
	if ue.Hint != brand.Name+" new --machine e2b" {
		t.Errorf("hint = %q", ue.Hint)
	}

	_, _, err = runRootCLI(t, "new", "--machine", "", "--detach")
	if !errors.As(err, &ue) || ue.Code != "machine_provider" || ue.Kind != client.KindUsage {
		t.Fatalf("empty --machine err = %#v, want machine_provider usage error", err)
	}
	if !strings.Contains(ue.Msg, "Only e2b") {
		t.Errorf("empty --machine msg = %q", ue.Msg)
	}

	for _, args := range [][]string{
		{"new", "my-vps", "--machine", "e2b", "--detach"},
		{"new", "--machine", "e2b", "--in", "other", "--detach"},
		{"new", "--machine", "e2b", "--dry-run"},
	} {
		_, _, err := runRootCLI(t, args...)
		if !errors.As(err, &ue) || ue.Code != "flags_conflict" {
			t.Fatalf("%v err = %#v, want flags_conflict", args, err)
		}
	}

	// Completion offers e2b for `new --machine`.
	out, _, err := runRootCLI(t, "__complete", "new", "--machine", "")
	if err != nil {
		t.Fatalf("__complete new --machine: %v", err)
	}
	if !strings.Contains(out, "e2b\t") {
		t.Fatalf("completion output = %q, want e2b", out)
	}
}

func TestNewMachineMissingTokenAndConfigCheck(t *testing.T) {
	fp := newFakeE2BProvider(t, func(_ int, req provider.Request, _ *fakeE2BMachine) error {
		if req.TokenCommand == "" {
			return &client.UserError{Msg: "no E2B API key", Code: "no_api_key"}
		}
		return nil
	})

	_, _, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--detach")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "machine_token" {
		t.Fatalf("missing token err = %#v, want machine_token", err)
	}
	if !strings.Contains(ue.Msg, "No API key for e2b") || !strings.Contains(ue.Hint, `[machines.e2b] token_command`) || !strings.HasSuffix(ue.Hint, ".") {
		t.Fatalf("err = %q / hint = %q", ue.Msg, ue.Hint)
	}

	// Valid [machines.e2b] passes config check and forwards template + token_command.
	writeTestSettings(t, "[machines.e2b]\ntoken_command = \"echo key\"\ntemplate = \"custom-tpl\"\n")
	chkOut, _, code := runConfigCheckMain(t, "config", "check", "--json")
	if code != 0 {
		t.Fatalf("config check failed (%d):\n%s", code, chkOut)
	}

	fp.onCreate = func(_ int, _ provider.Request, m *fakeE2BMachine) error {
		m.tr.Answers["sandbox.probe"] = gvisorProbe()
		m.tr.Answers["sandbox.prepare"] = api.PrepareResult{Level: api.LevelGVisor, Driver: "gvisor", BootMS: 120, Arch: "amd64"}
		return nil
	}
	if _, _, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--detach"); err != nil {
		t.Fatalf("new --machine e2b with [machines.e2b]: %v", err)
	}
	if len(fp.reqs) < 2 {
		t.Fatalf("expected 2 create requests, got %d", len(fp.reqs))
	}
	gotReq := fp.reqs[1]
	if gotReq.TokenCommand != "echo key" || gotReq.Template != "custom-tpl" {
		t.Fatalf("forwarded req = %+v", gotReq)
	}

	// Unknown key under [machines.e2b] fails config check.
	writeTestSettings(t, "[machines.e2b]\nbogus = \"x\"\n")
	_, _, code = runConfigCheckMain(t, "config", "check", "--json")
	if code == 0 {
		t.Fatal("config check accepted unknown key under [machines.e2b]")
	}
}

func TestNewMachineCreatePrepareRootStepAndRM(t *testing.T) {
	var capturedNew api.NewArgs
	var created *fakeE2BMachine
	newFakeE2BProvider(t, func(_ int, _ provider.Request, m *fakeE2BMachine) error {
		created = m
		// First probe requires a root step (userns-apparmor); after sudo -n /bin/sh -s
		// runs without prompting, the refreshed probe reports gvisor OK.
		m.tr.Answers["sandbox.probe"] = api.CapProbe{
			OS: "linux", Arch: "amd64", Kernel: "6.1.0",
			User: "user", UserNS: false, UserNSRestricted: true,
			Sudo: true, SudoPasswordless: true,
			MemTotal: 4 << 30, MemForSessions: 3 << 30,
		}
		m.tr.onRootStep = func() {
			m.tr.SetAnswer("sandbox.probe", gvisorProbe())
		}
		m.tr.Answers["sandbox.prepare"] = api.PrepareResult{
			Level: api.LevelGVisor, Driver: "gvisor", BootMS: 180, Arch: "amd64", MemTotal: 4 << 30,
		}
		m.tr.OnNew = func(a api.NewArgs) {
			capturedNew = a
		}
		return nil
	})

	_, stderr, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--detach")
	if err != nil {
		t.Fatalf("new --machine e2b: %v\n%s", err, stderr)
	}
	if created == nil {
		t.Fatal("machine was not created")
	}
	if len(created.tr.rootCmds) != 1 || created.tr.rootCmds[0] != "sudo -n /bin/sh -s" {
		t.Fatalf("rootCmds = %q, want [sudo -n /bin/sh -s]", created.tr.rootCmds)
	}
	if !strings.Contains(created.tr.rootStdins[0], "bwrap-userns-restrict") {
		t.Fatalf("root stdin lacked AppArmor step:\n%s", created.tr.rootStdins[0])
	}
	if capturedNew.Wall != api.LevelGVisor || capturedNew.Downgrade {
		t.Fatalf("new wall = %q downgrade=%v, want gvisor/false", capturedNew.Wall, capturedNew.Downgrade)
	}

	h, err := client.FindHost("m-work")
	if err != nil {
		t.Fatalf("FindHost(m-work): %v", err)
	}
	if h.Trusted || !h.IsSessionMachine() || h.Machine.Session != "work" || h.Machine.SessionID != "abcd2342" || h.WallFloor != api.LevelGVisor {
		t.Fatalf("saved host = %+v, machine = %+v", h, h.Machine)
	}

	// `host ls` marks the row `machine` and `host ls --json` includes session + session_id.
	lsOut, _, err := runRootCLI(t, "host", "ls")
	if err != nil {
		t.Fatalf("host ls: %v", err)
	}
	if !strings.Contains(lsOut, "m-work") || !strings.Contains(lsOut, "machine") || !strings.Contains(lsOut, "untrusted") {
		t.Fatalf("host ls output lacked machine marker:\n%s", lsOut)
	}
	jsonOut, _, err := runRootCLI(t, "host", "ls", "--json")
	if err != nil {
		t.Fatalf("host ls --json: %v", err)
	}
	var listed []map[string]any
	if err := json.Unmarshal([]byte(jsonOut), &listed); err != nil || len(listed) != 1 {
		t.Fatalf("host ls --json = %s, err = %v", jsonOut, err)
	}
	mach, _ := listed[0]["machine"].(map[string]any)
	if mach["session"] != "work" || mach["session_id"] != "abcd2342" {
		t.Fatalf("host ls --json machine = %+v", mach)
	}

	// Expose live session for rm; first simulate a refused delete check.
	created.tr.SetSessions([]client.Session{{ID: "abcd2342", Name: "work", Agent: "shell", Alive: true}})
	created.tr.Fail("delete", &proto.Error{Code: "unpulled_commits", Message: "session has unpulled commits"})
	if _, _, err := runRootCLI(t, "rm", "-y", "m-work/work"); err == nil {
		t.Fatal("rm succeeded despite refused delete RPC")
	}
	if created.stateNow() != client.MachineRunning {
		t.Fatalf("machine state after refused rm = %q, want running", created.stateNow())
	}
	if _, err := client.FindHost("m-work"); err != nil {
		t.Fatalf("host m-work was forgotten after refused rm: %v", err)
	}

	// Now allow delete: rm --json deletes the session, destroys the machine, forgets m-work, and prints valid JSON.
	created.tr.Fail("delete", nil)
	created.tr.Answers["delete"] = api.DeleteResult{Deleted: true}
	rmOut, rmErrOut, err := runRootCLI(t, "rm", "-y", "--json", "m-work/work")
	if err != nil {
		t.Fatalf("rm -y --json m-work/work: %v\n%s", err, rmErrOut)
	}
	if err := schema.ValidateCLIOutput("rm", []byte(rmOut)); err != nil {
		t.Fatalf("rm -y --json schema: %v\n%s", err, rmOut)
	}
	var rmJSON schema.RemoveResult
	if err := json.Unmarshal([]byte(rmOut), &rmJSON); err != nil || rmJSON.Host != "m-work" || !rmJSON.Deleted || rmJSON.ID != "abcd2342" {
		t.Fatalf("rm --json stdout = %q, decoded = %+v, err = %v", rmOut, rmJSON, err)
	}
	if created.stateNow() != client.MachineMissing {
		t.Fatalf("machine state after rm = %q, want missing", created.stateNow())
	}
	if _, err := client.FindHost("m-work"); err == nil {
		t.Fatal("host m-work still present after rm")
	}
}

func TestNewMachineRMAlreadyGone(t *testing.T) {
	var created *fakeE2BMachine
	newFakeE2BProvider(t, func(_ int, _ provider.Request, m *fakeE2BMachine) error {
		created = m
		m.tr.Answers["sandbox.probe"] = gvisorProbe()
		m.tr.Answers["sandbox.prepare"] = api.PrepareResult{Level: api.LevelGVisor, Driver: "gvisor", BootMS: 90, Arch: "amd64"}
		return nil
	})
	if _, _, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--detach"); err != nil {
		t.Fatalf("new --machine e2b: %v", err)
	}
	// Provider removes the sandbox externally.
	created.setState(client.MachineMissing)

	// Wrong session name on the gone machine must NOT forget it.
	if _, _, err := runRootCLI(t, "rm", "-y", "m-work/other"); err == nil {
		t.Fatal("rm with wrong session name succeeded on gone machine")
	}
	if _, err := client.FindHost("m-work"); err != nil {
		t.Fatal("host m-work forgotten on wrong session name")
	}

	// rm --json without -y must fail with needs_answer and keep the host.
	_, _, err := runRootCLI(t, "rm", "--json", "m-work/work")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Kind != client.KindNeedsAnswer {
		t.Fatalf("rm --json without -y err = %#v, want KindNeedsAnswer", err)
	}
	if _, err := client.FindHost("m-work"); err != nil {
		t.Fatal("host m-work forgotten by rm --json without -y")
	}

	// Matching session name with -y --json forgets the host without error and emits valid schema JSON.
	rmOut, stderr, err := runRootCLI(t, "rm", "-y", "--json", "m-work/work")
	if err != nil {
		t.Fatalf("rm gone session machine failed: %v\n%s", err, stderr)
	}
	if err := schema.ValidateCLIOutput("rm", []byte(rmOut)); err != nil {
		t.Fatalf("rm gone --json schema: %v\n%s", err, rmOut)
	}
	var rmJSON schema.RemoveResult
	if err := json.Unmarshal([]byte(rmOut), &rmJSON); err != nil || rmJSON.Host != "m-work" || !rmJSON.Deleted || rmJSON.ID != "abcd2342" || rmJSON.Address != "m-work/abcd2342" {
		t.Fatalf("rm gone --json = %q, decoded = %+v, err = %v", rmOut, rmJSON, err)
	}
	if _, err := client.FindHost("m-work"); err == nil {
		t.Fatal("host m-work still present after rm on gone machine")
	}
}

func TestNewMachineDowngradeRule(t *testing.T) {
	for _, tc := range []struct {
		name  string
		probe api.CapProbe
		level string
	}{
		{"process", processOnlyProbe(), api.LevelProcess},
		{"none", noneOnlyProbe(), api.LevelNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var machines []*fakeE2BMachine
			var captured api.NewArgs
			newFakeE2BProvider(t, func(_ int, _ provider.Request, m *fakeE2BMachine) error {
				machines = append(machines, m)
				m.tr.Answers["sandbox.probe"] = tc.probe
				if tc.level != api.LevelNone {
					m.tr.Answers["sandbox.prepare"] = api.PrepareResult{Level: tc.level, Driver: tc.level, BootMS: 50, Arch: "amd64"}
				}
				m.tr.OnNew = func(a api.NewArgs) { captured = a }
				return nil
			})

			// Without --downgrade: refused, machine destroyed, host forgotten.
			_, _, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--detach")
			var ue *client.UserError
			if !errors.As(err, &ue) || ue.Code != "wall_floor" || ue.Kind != client.KindRefused {
				t.Fatalf("without --downgrade err = %#v, want wall_floor", err)
			}
			if !strings.Contains(ue.Hint, "--machine e2b --downgrade") {
				t.Errorf("hint = %q, want --machine e2b --downgrade", ue.Hint)
			}
			if len(machines) != 1 || machines[0].stateNow() != client.MachineMissing {
				t.Fatalf("refused machine was not destroyed: %+v", machines)
			}
			if _, err := client.FindHost("m-work"); err == nil {
				t.Fatal("m-work left in hosts.toml after wall_floor refusal")
			}

			// With --downgrade: starts at probed level and records DowngradedFrom=gvisor.
			if _, _, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--downgrade", "--detach"); err != nil {
				t.Fatalf("with --downgrade: %v", err)
			}
			if captured.Wall != tc.level || !captured.Downgrade || captured.DowngradedFrom != api.LevelGVisor {
				t.Fatalf("new args = wall:%q downgrade:%v from:%q, want %s/true/gvisor",
					captured.Wall, captured.Downgrade, captured.DowngradedFrom, tc.level)
			}
		})
	}
}

func TestNewMachineSecretsExposedOnly(t *testing.T) {
	var machines []*fakeE2BMachine
	var captured api.NewArgs
	newFakeE2BProvider(t, func(_ int, _ provider.Request, m *fakeE2BMachine) error {
		machines = append(machines, m)
		m.tr.Answers["sandbox.probe"] = gvisorProbe()
		m.tr.Answers["sandbox.prepare"] = api.PrepareResult{Level: api.LevelGVisor, Driver: "gvisor", BootMS: 80, Arch: "amd64"}
		m.tr.OnNew = func(a api.NewArgs) { captured = a }
		return nil
	})
	marker := filepath.Join(t.TempDir(), "ran")
	writeTestSettings(t, fmt.Sprintf(`
[secrets.DISALLOWED]
run = "touch %s && echo nope"

[secrets.ALLOWED_BOUND]
run = "echo secret-val"
hosts = ["api.example.com"]
on_hosts = ["e2b"]
`, marker))

	// Disallowed secret refuses, rolls back machine, and never executes its command.
	_, _, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--secret", "DISALLOWED", "--detach")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "grant_refused" {
		t.Fatalf("disallowed secret err = %#v, want grant_refused", err)
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("disallowed secret command ran")
	}
	if len(machines) != 1 || machines[0].stateNow() != client.MachineMissing {
		t.Fatalf("machine not rolled back after secret refusal")
	}
	if _, err := client.FindHost("m-work"); err == nil {
		t.Fatal("host m-work left after secret refusal")
	}

	// Allowed secret reaches the machine only as an exposed secret (Q22).
	if _, _, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--secret", "ALLOWED_BOUND", "--detach"); err != nil {
		t.Fatalf("allowed secret: %v", err)
	}
	if !slices.Equal(captured.ExposedSecrets, []string{"ALLOWED_BOUND"}) {
		t.Fatalf("ExposedSecrets = %v, want [ALLOWED_BOUND]", captured.ExposedSecrets)
	}
	if len(captured.SecretBinds) != 0 {
		t.Fatalf("SecretBinds = %+v, want empty on per-session machine", captured.SecretBinds)
	}
	if string(captured.Secrets["ALLOWED_BOUND"]) != "secret-val" {
		t.Fatalf("Secrets = %+v", captured.Secrets)
	}
}

func TestNewMachineRollbackAndCountPartialFailure(t *testing.T) {
	t.Run("destroy failure leaves host marked machine in hosts.toml", func(t *testing.T) {
		newFakeE2BProvider(t, func(_ int, _ provider.Request, m *fakeE2BMachine) error {
			m.destroyErr = errors.New("api unreachable")
			m.tr.Answers["sandbox.probe"] = gvisorProbe()
			m.tr.Answers["sandbox.prepare"] = api.PrepareResult{Level: api.LevelGVisor, Driver: "gvisor", BootMS: 70, Arch: "amd64"}
			m.tr.Fail("new", &proto.Error{Code: "start_failed", Message: "boom"})
			return nil
		})
		_, stderr, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--detach")
		if err == nil {
			t.Fatal("expected start failure")
		}
		if !strings.Contains(stderr, "host rm m-work --destroy") {
			t.Errorf("stderr lacked host rm --destroy hint:\n%s", stderr)
		}
		h, ferr := client.FindHost("m-work")
		if ferr != nil || !h.IsSessionMachine() {
			t.Fatalf("expected leftover session machine host in hosts.toml, got %+v, %v", h, ferr)
		}
	})

	t.Run("count creates independent machines and rolls back only failed one", func(t *testing.T) {
		var machines []*fakeE2BMachine
		newFakeE2BProvider(t, func(idx int, _ provider.Request, m *fakeE2BMachine) error {
			machines = append(machines, m)
			m.tr.Answers["sandbox.probe"] = gvisorProbe()
			m.tr.Answers["sandbox.prepare"] = api.PrepareResult{Level: api.LevelGVisor, Driver: "gvisor", BootMS: 60, Arch: "amd64"}
			if idx == 2 {
				m.tr.Fail("new", &proto.Error{Code: "start_failed", Message: "second failed"})
			}
			return nil
		})
		stdout, stderr, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "job", "--count", "2", "--detach", "--json")
		if err == nil {
			t.Fatal("expected partial failure exit error")
		}
		if len(machines) != 2 {
			t.Fatalf("created %d machines, want 2", len(machines))
		}
		if machines[0].stateNow() != client.MachineRunning {
			t.Fatalf("machine 1 state = %q, want running\nstderr:\n%s", machines[0].stateNow(), stderr)
		}
		if machines[1].stateNow() != client.MachineMissing {
			t.Fatalf("machine 2 state = %q, want missing after rollback", machines[1].stateNow())
		}
		if _, err := client.FindHost("m-job-1"); err != nil {
			t.Fatalf("m-job-1 missing: %v", err)
		}
		if _, err := client.FindHost("m-job-2"); err == nil {
			t.Fatal("m-job-2 should have been forgotten after rollback")
		}
		var arr []map[string]any
		if err := json.Unmarshal([]byte(stdout), &arr); err != nil || len(arr) != 2 {
			t.Fatalf("count JSON = %q, err = %v", stdout, err)
		}
		if arr[0]["host"] != "m-job-1" || arr[1]["name"] != "job-2" {
			t.Fatalf("count JSON items = %+v", arr)
		}
		assertJSONOnlyStderr(t, stderr)
	})
}

func assertJSONOnlyStderr(t *testing.T, stderr string) []string {
	t.Helper()
	var lines []string
	for _, raw := range strings.Split(stderr, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if !json.Valid([]byte(line)) {
			t.Fatalf("non-JSON line on stderr under --json: %q\nfull stderr:\n%s", line, stderr)
		}
		lines = append(lines, line)
	}
	return lines
}

func TestNewMachineJSONStderrContract(t *testing.T) {
	t.Run("clean detach --json writes zero lines to stderr", func(t *testing.T) {
		newFakeE2BProvider(t, func(_ int, req provider.Request, m *fakeE2BMachine) error {
			if req.Out != nil {
				_, _ = fmt.Fprintln(req.Out, "  Created the sandbox e2b-sb-1")
			}
			m.tr.Answers["sandbox.probe"] = gvisorProbe()
			m.tr.Answers["sandbox.prepare"] = api.PrepareResult{Level: api.LevelGVisor, Driver: "gvisor", BootMS: 55, Arch: "amd64"}
			return nil
		})
		stdout, stderr, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "clean", "--detach", "--json")
		if err != nil {
			t.Fatalf("new --machine e2b --detach --json: %v\nstderr:\n%s", err, stderr)
		}
		if err := schema.ValidateCLIOutput("session", []byte(stdout)); err != nil {
			t.Fatalf("new --json schema: %v\n%s", err, stdout)
		}
		if lines := assertJSONOnlyStderr(t, stderr); len(lines) != 0 {
			t.Fatalf("expected empty stderr on clean --json start, got %q", lines)
		}
	})

	t.Run("rollback destroy failure under --json emits machine_leftover warning JSON", func(t *testing.T) {
		newFakeE2BProvider(t, func(_ int, req provider.Request, m *fakeE2BMachine) error {
			if req.Out != nil {
				_, _ = fmt.Fprintln(req.Out, "  Created the sandbox e2b-sb-1")
			}
			m.destroyErr = errors.New("api unreachable")
			m.tr.Answers["sandbox.probe"] = gvisorProbe()
			m.tr.Answers["sandbox.prepare"] = api.PrepareResult{Level: api.LevelGVisor, Driver: "gvisor", BootMS: 55, Arch: "amd64"}
			m.tr.Fail("new", &proto.Error{Code: "start_failed", Message: "boom"})
			return nil
		})
		_, stderr, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "leftover", "--detach", "--json")
		if err == nil {
			t.Fatal("expected start failure")
		}
		lines := assertJSONOnlyStderr(t, stderr)
		foundLeftover := false
		for _, line := range lines {
			var wl schema.WarningLine
			if err := json.Unmarshal([]byte(line), &wl); err == nil && wl.Warning.Code == "machine_leftover" {
				foundLeftover = true
				if !strings.Contains(wl.Warning.Message, "host rm m-leftover --destroy") {
					t.Errorf("machine_leftover message = %q, want host rm hint", wl.Warning.Message)
				}
			}
		}
		if !foundLeftover {
			t.Fatalf("expected machine_leftover JSON warning on stderr, got:\n%s", stderr)
		}
	})
}

func TestNewMachineBootFailedRollbackAndDowngradeNone(t *testing.T) {
	var machines []*fakeE2BMachine
	var captured api.NewArgs
	prepareCalled := 0
	newFakeE2BProvider(t, func(idx int, _ provider.Request, m *fakeE2BMachine) error {
		machines = append(machines, m)
		m.tr.Answers["sandbox.probe"] = gvisorProbe()
		if idx == 1 {
			m.tr.Fail("sandbox.prepare", &proto.Error{Code: "prepare_failed", Message: "runsc boot failed"})
		} else {
			m.tr.Fail("sandbox.prepare", &proto.Error{Code: "unexpected_prepare", Message: "sandbox.prepare must not run on --wall none --downgrade"})
		}
		m.tr.OnNew = func(a api.NewArgs) {
			captured = a
		}
		return nil
	})

	// First run: test boot fails -> prepare_failed with --wall none --downgrade hint, machine destroyed and forgotten.
	_, _, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--detach")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "prepare_failed" {
		t.Fatalf("bootFailed err = %#v, want prepare_failed", err)
	}
	if !strings.Contains(ue.Hint, "--machine e2b --wall none --downgrade") {
		t.Errorf("bootFailed hint = %q, want --machine e2b --wall none --downgrade", ue.Hint)
	}
	if len(machines) != 1 || machines[0].stateNow() != client.MachineMissing {
		t.Fatalf("machine not rolled back after bootFailed: %+v", machines)
	}
	if _, err := client.FindHost("m-work"); err == nil {
		t.Fatal("m-work left in hosts.toml after bootFailed rollback")
	}

	// Second run: following the hint (--wall none --downgrade) skips sandbox.prepare and starts with DowngradedFrom=gvisor.
	stdout, stderr, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--wall", "none", "--downgrade", "--detach", "--json")
	if err != nil {
		t.Fatalf("--wall none --downgrade failed: %v\nstderr:\n%s", err, stderr)
	}
	if err := schema.ValidateCLIOutput("session", []byte(stdout)); err != nil {
		t.Fatalf("new --json schema: %v\n%s", err, stdout)
	}
	assertJSONOnlyStderr(t, stderr)
	if len(machines) != 2 || machines[1].stateNow() != client.MachineRunning {
		t.Fatalf("recovery machine state = %+v, want running", machines)
	}
	for _, op := range machines[1].tr.Requests() {
		if op == "sandbox.prepare" {
			prepareCalled++
		}
	}
	if prepareCalled != 0 {
		t.Fatalf("sandbox.prepare ran %d times on --wall none --downgrade, want 0", prepareCalled)
	}
	if captured.Wall != api.LevelNone || !captured.Downgrade || captured.DowngradedFrom != api.LevelGVisor {
		t.Fatalf("captured new args = wall:%q downgrade:%v from:%q, want none/true/gvisor",
			captured.Wall, captured.Downgrade, captured.DowngradedFrom)
	}
}

func TestNewMachineSaveHostFailureRetainsOwnerRecord(t *testing.T) {
	var created *fakeE2BMachine
	var savedHostsBeforeStart []byte
	newFakeE2BProvider(t, func(_ int, _ provider.Request, m *fakeE2BMachine) error {
		created = m
		m.tr.Answers["sandbox.probe"] = gvisorProbe()
		m.tr.Answers["sandbox.prepare"] = api.PrepareResult{Level: api.LevelGVisor, Driver: "gvisor", BootMS: 55, Arch: "amd64"}
		m.tr.OnNew = func(api.NewArgs) {
			// Snapshot hosts.toml (which lacks session_id), then corrupt it so the
			// post-start SaveHost fails deterministically on every platform.
			savedHostsBeforeStart, _ = os.ReadFile(client.HostsPath())
			_ = os.WriteFile(client.HostsPath(), []byte("[[hosts]\nbroken = [[\n"), 0o600)
		}
		return nil
	})

	_, _, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--detach")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "machine_save_failed" {
		t.Fatalf("err = %#v, want machine_save_failed", err)
	}
	if !strings.Contains(ue.Msg, "m-work/abcd2342") {
		t.Fatalf("error message = %q, want started host/session ID m-work/abcd2342", ue.Msg)
	}
	if created == nil || created.stateNow() != client.MachineRunning {
		t.Fatalf("already-started machine must not be rolled back on SaveHost failure")
	}

	// Restore pre-start hosts.toml (without session_id) and rename the session:
	// the fallback owner record under HostStateDir must still identify ownership
	// so `rm` destroys the provider machine and cleans up the fallback record.
	if err := os.WriteFile(client.HostsPath(), savedHostsBeforeStart, 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := client.FindHost("m-work")
	if err != nil || h.Machine.SessionID != "" {
		t.Fatalf("pre-rm host = %+v, err=%v, want empty SessionID", h, err)
	}
	if got := client.DefaultStore().LoadSessionMachineOwner("m-work"); got != "abcd2342" {
		t.Fatalf("LoadSessionMachineOwner(m-work) = %q, want abcd2342", got)
	}

	created.tr.SetSessions([]client.Session{{ID: "abcd2342", Name: "renamed-work", Agent: "shell", Alive: true}})
	created.tr.Answers["delete"] = api.DeleteResult{Deleted: true}
	if _, stderr, err := runRootCLI(t, "rm", "-y", "m-work/renamed-work"); err != nil {
		t.Fatalf("rm renamed session failed: %v\n%s", err, stderr)
	}
	if created.stateNow() != client.MachineMissing {
		t.Fatalf("machine state after rm of renamed session = %q, want missing", created.stateNow())
	}
	if got := client.DefaultStore().LoadSessionMachineOwner("m-work"); got != "" {
		t.Fatalf("fallback owner record still present after forget: %q", got)
	}
}
