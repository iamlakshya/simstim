package hosttest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/supervisor"
)

const (
	defaultDropTimeout       = 10 * time.Second
	defaultRunMaxOutputBytes = 4 << 20
)

// Transport is a client.Transport to this machine. Start serves the real
// bridge, host.RunBridge, in this process over pipes, whatever the remote
// command says; Run runs the command with sh, here.
type Transport struct {
	mu                sync.Mutex
	remotes           []string
	open              map[*bridgeProc]bool
	down              error
	tb                testing.TB
	dropTimeout       time.Duration
	maxRunOutputBytes int
}

// Remotes lists the commands that Start and Run were given, in order.
func (t *Transport) Remotes() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.remotes...)
}

// Drop ends every open bridge connection at once, as a dropped network
// would, and waits up to a bounded deadline for each in-process helper
// goroutine to finish. It returns how many connections it ended.
func (t *Transport) Drop() int {
	t.mu.Lock()
	procs := make([]*bridgeProc, 0, len(t.open))
	for p := range t.open {
		procs = append(procs, p)
	}
	timeout := t.dropTimeout
	tb := t.tb
	t.mu.Unlock()
	if timeout <= 0 {
		timeout = defaultDropTimeout
	}
	for _, p := range procs {
		p.Kill()
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for _, p := range procs {
		select {
		case <-p.done:
		case <-timer.C:
			if tb != nil {
				tb.Errorf("hosttest: Transport.Drop timed out after %s waiting for helper goroutine to stop", timeout)
			}
			return len(procs)
		}
	}
	return len(procs)
}

// Open counts the bridge connections that are open now.
func (t *Transport) Open() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.open)
}

// SetDown makes Start fail with err, as an unreachable host does, until it
// is called with nil.
func (t *Transport) SetDown(err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.down = err
}

// ReachHint is fixed.
func (t *Transport) ReachHint() string { return "check the test host" }

// Run runs remote with sh on this machine in its own process group, with
// bounded stdout and stderr capture and finite pipe draining on cancel.
func (t *Transport) Run(ctx context.Context, remote string, stdin io.Reader) ([]byte, error) {
	t.mu.Lock()
	t.remotes = append(t.remotes, remote)
	maxBytes := t.maxRunOutputBytes
	t.mu.Unlock()
	if maxBytes <= 0 {
		maxBytes = defaultRunMaxOutputBytes
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(runCtx, "/bin/sh", "-c", remote)
	configureRunCmd(cmd)
	cmd.Stdin = stdin
	stdout := &limitedRunBuffer{limit: maxBytes, onOverflow: cancel}
	stderr := &limitedRunBuffer{limit: maxBytes, onOverflow: cancel}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	out := stdout.Bytes()
	if stdout.Overflowed() {
		return out, fmt.Errorf("command stdout exceeded %d-byte limit", maxBytes)
	}
	if stderr.Overflowed() {
		return out, fmt.Errorf("command stderr exceeded %d-byte limit: %s", maxBytes, bytes.TrimSpace(stderr.Bytes()))
	}
	if err != nil {
		return out, fmt.Errorf("%w: %s", err, bytes.TrimSpace(stderr.Bytes()))
	}
	return out, nil
}

type limitedRunBuffer struct {
	mu         sync.Mutex
	buf        bytes.Buffer
	limit      int
	overflowed bool
	onOverflow func()
}

func (b *limitedRunBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	if b.overflowed {
		b.mu.Unlock()
		return len(p), nil
	}
	rem := b.limit - b.buf.Len()
	if len(p) <= rem {
		_, _ = b.buf.Write(p)
		b.mu.Unlock()
		return len(p), nil
	}
	if rem > 0 {
		_, _ = b.buf.Write(p[:rem])
	}
	b.overflowed = true
	cb := b.onOverflow
	b.mu.Unlock()
	if cb != nil {
		cb()
	}
	return len(p), nil
}

func (b *limitedRunBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf.Bytes()...)
}

func (b *limitedRunBuffer) Overflowed() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.overflowed
}

// Start serves the bridge on the returned process's stdin and stdout. When
// ctx ends, the bridge is killed, as an SSH transport kills ssh.
func (t *Transport) Start(ctx context.Context, remote string) (client.Proc, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.remotes = append(t.remotes, remote)
	if t.down != nil {
		return nil, t.down
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	p := &bridgeProc{in: inW, out: outR, done: make(chan struct{})}
	if t.open == nil {
		t.open = map[*bridgeProc]bool{}
	}
	t.open[p] = true
	stop := context.AfterFunc(ctx, p.Kill)
	go func() { //nolint:contextcheck // RunBridge and friends have no context: like the real helper, they run until their input closes, and ctx closes them through Kill
		p.err = runHelperInProcess(remote, inR, outW)
		if p.err != nil {
			p.stderr = p.err.Error()
		}
		stop()
		_ = outW.Close()
		_ = inR.Close()
		t.mu.Lock()
		delete(t.open, p)
		t.mu.Unlock()
		close(p.done)
	}()
	return p, nil
}

// runHelperInProcess dispatches the helper's streaming subcommands in this
// process over pipes, matching what the real host helper does over SSH.
func runHelperInProcess(remote string, in io.Reader, out io.Writer) error {
	args := splitRemoteArgs(remote)
	if len(args) >= 3 {
		switch args[1] {
		case "sftp":
			if len(args) >= 4 && args[2] == "--stage" {
				return host.RunStageSFTP(args[3], in, out)
			}
			return host.RunSFTP(args[2], in, out)
		case "ssh-exec":
			return host.RunSSHExec(args[2], in, out)
		case "dial-port":
			return host.RunDialPort(args[2:], in, out)
		case "pull-bundle":
			return host.RunPullBundle(args[2], in, out, supervisor.PullBundle)
		}
	}
	return host.RunBridgeWithOptions(in, out, host.BridgeOptions{
		WalledStoppedSFTP: supervisor.ServeStoppedSFTPWithCancel,
	})
}

// splitRemoteArgs parses whitespace-separated tokens from a POSIX shell
// command line supporting single quotes, double quotes, and backslash escapes
// (including the '\” sequence produced by shellWord).
func splitRemoteArgs(s string) []string {
	var out []string
	var cur strings.Builder
	inToken, inSingle, inDouble := false, false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inSingle:
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
		case inDouble:
			i, inDouble = stepDoubleQuoted(s, i, &cur)
		case c == '\'':
			inSingle, inToken = true, true
		case c == '"':
			inDouble, inToken = true, true
		case c == '\\':
			inToken = true
			i = stepUnquotedEscape(s, i, &cur)
		case c == ' ' || c == '\t' || c == '\n':
			if inToken {
				out = append(out, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteByte(c)
			inToken = true
		}
	}
	if inToken {
		out = append(out, cur.String())
	}
	return out
}

func stepDoubleQuoted(s string, i int, cur *strings.Builder) (nextIdx int, stillInDouble bool) {
	c := s[i]
	switch {
	case c == '"':
		return i, false
	case c == '\\' && i+1 < len(s):
		switch next := s[i+1]; next {
		case '"', '\\', '$', '`', '\n':
			cur.WriteByte(next)
			return i + 1, true
		}
	}
	cur.WriteByte(c)
	return i, true
}

func stepUnquotedEscape(s string, i int, cur *strings.Builder) int {
	if i+1 >= len(s) {
		cur.WriteByte('\\')
		return i
	}
	if s[i+1] != '\n' {
		cur.WriteByte(s[i+1])
	}
	return i + 1
}

type bridgeProc struct {
	in     *io.PipeWriter
	out    *io.PipeReader
	done   chan struct{}
	err    error
	stderr string
}

var errKilled = errors.New("killed")

func (p *bridgeProc) Stdin() io.WriteCloser { return p.in }
func (p *bridgeProc) Stdout() io.Reader     { return p.out }
func (p *bridgeProc) Stderr() string {
	select {
	case <-p.done:
		return p.stderr
	default:
		return ""
	}
}

func (p *bridgeProc) Wait() error {
	<-p.done
	return p.err
}

func (p *bridgeProc) Kill() {
	_ = p.in.CloseWithError(errKilled)
	_ = p.out.CloseWithError(errKilled)
}

// machine is a client.Lifecycle that is always running, reached through a
// Transport.
type machine struct{ t *Transport }

func (machine) Status(context.Context) (string, error) { return client.MachineRunning, nil }
func (machine) Start(context.Context) error            { return nil }
func (machine) Stop(context.Context) error             { return nil }
func (machine) Destroy(context.Context) error          { return nil }
func (m machine) Transport(context.Context, bool) (client.Transport, error) {
	return m.t, nil
}

// Provider is the provider name that ClientHost's hosts use.
const Provider = "hosttest"

var (
	machinesMu sync.Mutex
	machines   = map[string]*Transport{}
	registered sync.Once
)

// ClientHost returns a client.Host named name that reaches this host through
// a new Transport, as a host made by `host create` would. The client finds
// it by its machine, so it needs no SSH.
func (h *Host) ClientHost(name string) (client.Host, *Transport) {
	registered.Do(func() {
		client.RegisterProvider(Provider, func(ch client.Host) (client.Lifecycle, error) {
			machinesMu.Lock()
			defer machinesMu.Unlock()
			t := machines[ch.Machine.ID]
			if t == nil {
				return nil, fmt.Errorf("no test machine %q", ch.Machine.ID)
			}
			return machine{t}, nil
		})
	})
	t := &Transport{tb: h.t}
	id := h.Root + "/" + name
	machinesMu.Lock()
	machines[id] = t
	machinesMu.Unlock()
	h.t.Cleanup(func() {
		t.Drop()
		machinesMu.Lock()
		delete(machines, id)
		machinesMu.Unlock()
	})
	return client.Host{Name: name, Machine: &client.Machine{Provider: Provider, ID: id}}, t
}
