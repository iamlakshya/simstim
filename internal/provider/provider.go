// Package provider makes hosts: the VMs, containers and sandboxes that `host
// create` starts, bootstraps and connects, and `host destroy` deletes. Each
// provider is a sub-package (lima, docker, e2b). The client reaches their
// machines through the lifecycle and transport they return. The design is in
// docs/contributing/decisions/0013-host-providers.md.
package provider

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/ring"
)

// Provider makes machines for new hosts, and opens the lifecycle of the
// machines it made. With the Lifecycle it returns, it covers create, status,
// start or resume, stop or pause, destroy, and the transport.
type Provider interface {
	// Name is the word for the provider in `host create <name>` and in
	// hosts.toml.
	Name() string
	// Create makes a machine for a new host and returns the host to save,
	// with its machine recorded. Progress lines go to req.Out.
	Create(ctx context.Context, req Request) (client.Host, error)
	// Open returns the lifecycle of a machine this provider made.
	Open(h client.Host) (client.Lifecycle, error)
}

// Request describes the machine to make for a new host.
type Request struct {
	// Name is the new host's name.
	Name string
	// CPUs sizes a VM's processors.
	CPUs int
	// Memory and Disk size a VM, in bytes. Zero means the provider's default.
	Memory, Disk int64
	// Image is the container image, for docker.
	Image string
	// Template is the sandbox template, for e2b.
	Template string
	// IdleStop is how long the host may idle before it stops ("" for the
	// provider's default, or "never").
	IdleStop string
	// Autostart asks a local Lima VM on macOS to start automatically through
	// `limactl autostart`: "boot", "login", "off" or "".
	Autostart string
	// AutostartExplicit is true when the caller chose Autostart on the command
	// line rather than taking a default, so a missing sudo fails instead of
	// falling back to login.
	AutostartExplicit bool
	// Interactive is true when stdin, stdout and stderr are a terminal and
	// input is allowed, so `limactl autostart enable --condition=boot` may
	// prompt for sudo.
	Interactive bool
	// Trusted overrides the provider's default host trust when non-nil
	// (decision 0062).
	Trusted *bool
	// TokenCommand prints an API key, for providers that need one.
	TokenCommand string
	// Session names the single session when `new --machine` creates this host.
	Session string
	// Out gets progress lines.
	Out io.Writer
}

// MachineName is the provider-side name of a host's machine: the product
// name, a dash and the host's name. It marks what the product made.
func MachineName(host string) string { return brand.Name + "-" + host }

// Exec runs a provider's command-line tool (limactl, docker) and returns its
// stdout. A failure carries the end of its stderr. A missing tool is a user
// error that says where to get it.
func Exec(ctx context.Context, install string, name string, args ...string) ([]byte, error) {
	return ExecInput(ctx, nil, install, name, args...)
}

// Execution bounds shared by provider adapters.
const (
	// ExecWaitDelay limits how long exec.Cmd waits for grandchildren holding
	// stdout or stderr pipes open after the child exits or ctx ends.
	ExecWaitDelay = 2 * time.Second
	// MaxStderrBytes caps captured stderr per provider command while keeping
	// the newest lines for diagnostics.
	MaxStderrBytes = 256 << 10
)

// MaxOutputBytes caps captured stdout for non-streaming provider Run and Exec
// calls. Callers expecting larger output use Transport.Start instead. Tests
// may temporarily lower it.
var MaxOutputBytes int64 = 16 << 20

// ErrOutputLimit reports that a command wrote more stdout than its capture cap.
var ErrOutputLimit = errors.New("command output exceeded limit")

// LimitedBuffer captures up to limit bytes and fails writes once exceeded.
type LimitedBuffer struct {
	buf        bytes.Buffer
	limit      int64
	overflow   bool
	onOverflow func()
}

// NewLimitedBuffer returns a writer that accepts at most limit bytes.
func NewLimitedBuffer(limit int64) *LimitedBuffer {
	return &LimitedBuffer{limit: limit}
}

// WithOnOverflow registers a callback invoked once when a write exceeds limit
// (for example, to cancel a subprocess that stopped writing after overflowing).
func (b *LimitedBuffer) WithOnOverflow(fn func()) *LimitedBuffer {
	b.onOverflow = fn
	return b
}

// Write appends up to the remaining capacity, returning ErrOutputLimit if p
// would exceed the limit.
func (b *LimitedBuffer) Write(p []byte) (int, error) {
	if b.overflow {
		return 0, ErrOutputLimit
	}
	rem := b.limit - int64(b.buf.Len())
	if int64(len(p)) > rem {
		if rem > 0 {
			_, _ = b.buf.Write(p[:rem])
		}
		b.overflow = true
		if b.onOverflow != nil {
			b.onOverflow()
		}
		return int(rem), ErrOutputLimit
	}
	return b.buf.Write(p) //nolint:wrapcheck // bytes.Buffer.Write never fails
}

// Bytes returns the captured bytes up to the limit.
func (b *LimitedBuffer) Bytes() []byte { return b.buf.Bytes() }

// String returns the captured bytes as a string.
func (b *LimitedBuffer) String() string { return b.buf.String() }

// Overflowed reports whether a write exceeded the buffer limit.
func (b *LimitedBuffer) Overflowed() bool { return b.overflow }

// TailBuffer keeps the newest size bytes written to it without unbounded growth.
type TailBuffer struct {
	r *ring.Ring
	n int
}

// NewTailBuffer returns an io.Writer keeping at most the newest size bytes.
func NewTailBuffer(size int) *TailBuffer {
	return &TailBuffer{r: ring.New(size), n: size}
}

// Write records p in the ring buffer.
func (b *TailBuffer) Write(p []byte) (int, error) {
	b.r.Write(p)
	return len(p), nil
}

// String returns the retained tail, trimming any split leading UTF-8 bytes.
func (b *TailBuffer) String() string {
	data, start := b.r.Tail(b.n)
	if start > 0 {
		for len(data) > 0 && !utf8.RuneStart(data[0]) {
			data = data[1:]
		}
	}
	return string(data)
}

// ExecInput is Exec with stdin.
func ExecInput(ctx context.Context, stdin io.Reader, install string, name string, args ...string) ([]byte, error) {
	if _, err := exec.LookPath(name); err != nil {
		return nil, &client.UserError{Msg: name + " is not installed, or not on your PATH", Hint: install, Code: "tool_missing"}
	}
	cmdCtx, cancelCmd := context.WithCancel(ctx)
	defer cancelCmd()
	cmd := exec.CommandContext(cmdCtx, name, args...)
	cmd.WaitDelay = ExecWaitDelay
	cmd.Stdin = stdin
	out := NewLimitedBuffer(MaxOutputBytes).WithOnOverflow(cancelCmd)
	errb := NewTailBuffer(MaxStderrBytes)
	cmd.Stdout, cmd.Stderr = out, errb
	if err := cmd.Run(); err != nil {
		if out.Overflowed() {
			return out.Bytes(), fmt.Errorf("%s %s: %w (%d bytes)", name, firstWord(args), ErrOutputLimit, out.limit)
		}
		if ctx.Err() != nil {
			return out.Bytes(), fmt.Errorf("%s %s: %w", name, firstWord(args), ctx.Err())
		}
		stderr := errb.String()
		return out.Bytes(), &ExecError{
			Msg:    fmt.Sprintf("%s %s: %v: %s", name, firstWord(args), err, Tail(stderr, 3)),
			Stderr: stderr,
			Err:    err,
		}
	}
	if out.Overflowed() {
		return out.Bytes(), fmt.Errorf("%s %s: %w (%d bytes)", name, firstWord(args), ErrOutputLimit, out.limit)
	}
	return out.Bytes(), nil
}

// ExecError is a provider tool that failed. Its message ends with the last
// lines of the tool's stderr, cleaned by Tail. Stderr keeps all of it, as
// the tool wrote it, for a caller that looks for a known message. A caller
// that shows Stderr cleans it first.
type ExecError struct {
	Msg    string
	Stderr string
	Err    error
}

func (e *ExecError) Error() string { return e.Msg }

// Unwrap returns the error of the run, such as an *exec.ExitError.
func (e *ExecError) Unwrap() error { return e.Err }

// Tail is the last n non-empty lines of s, joined by "; ". s is what a
// command wrote to stderr, often a host's own text, and errors show it: so
// each line is cleaned (client.CleanLine).
func Tail(s string, n int) string {
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(s), "\n") {
		if l = strings.TrimSpace(client.CleanLine(l)); l != "" {
			lines = append(lines, l)
		}
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "; ")
}

func firstWord(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return args[0]
}

// ErrExists is returned by Create when the provider already has a machine
// with the new host's name.
var ErrExists = errors.New("a machine with that name already exists")
