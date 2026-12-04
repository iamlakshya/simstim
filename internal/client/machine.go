package client

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
)

// Machine records the VM, container or sandbox that `host create` made for a
// host. `host rm --destroy` deletes it.
type Machine struct {
	// Provider names the provider that made the machine: "lima", "docker"
	// or "e2b".
	Provider string `toml:"provider"`
	// ID names the machine as the provider knows it: the Lima instance, the
	// Docker container, or the E2B sandbox ID.
	ID string `toml:"id"`
	// User runs the helper and the sessions on docker and e2b hosts. Lima
	// hosts use the user from Lima's SSH config.
	User string `toml:"user,omitempty"`
	// Image names the container image a docker host was made from.
	Image string `toml:"image,omitempty"`
	// Template names the E2B template a sandbox was made from. It sets the
	// sandbox's CPUs and memory.
	Template string `toml:"template,omitempty"`
	// IdleStop sets how long the host may go with no client connected and no
	// session working before it stops: a duration such as "30m", or "never".
	// A Lima VM powers itself off (30m by default; it needs passwordless
	// sudo). An E2B sandbox pauses when its lease runs out (15m by default).
	IdleStop string `toml:"idle_stop,omitempty"`
	// Autostart says when a local Lima VM on macOS starts by itself through
	// `limactl autostart`: "boot" (at system boot), "login" (when you log in),
	// or empty (off).
	Autostart string `toml:"autostart,omitempty" json:"-"`
	// BusyLease sets how long an E2B sandbox keeps running after the last
	// client goes, while a session is working (60m by default).
	BusyLease string `toml:"busy_lease,omitempty"`
	// TokenCommand prints the E2B API key, for example a read from your
	// keychain. It is used when E2B_API_KEY is not set and the E2B CLI is not
	// logged in. The key is never written down.
	TokenCommand string `toml:"token_command,omitempty"`
	// Stdin says how keys reach an E2B sandbox: "send" (one request for each
	// chunk, the default) or "stream" (one long request; not yet proved on
	// E2B's servers).
	Stdin string `toml:"stdin,omitempty"`
	// Created records when `host create` made this machine (RFC3339Nano UTC),
	// so two machines of the same host and provider ID can be told apart.
	Created string `toml:"created,omitempty" json:"-"`
	// Session names the session when `new --machine <provider>` made this
	// machine for one session. `rm` destroys the machine and forgets the host
	// when that session ends.
	Session string `toml:"session,omitempty"`
	// SessionID records the stable session ID once the initial start succeeds.
	SessionID string `toml:"session_id,omitempty"`
}

// IsSessionMachine reports whether h is a per-session provider machine created
// by `new --machine <provider>` (isolation spec 21.8).
func (h Host) IsSessionMachine() bool {
	return h.Machine != nil && strings.TrimSpace(h.Machine.Session) != ""
}

// Machine states, as a Lifecycle reports them.
const (
	MachineRunning  = "running"
	MachineStopped  = "stopped" // stopped, exited or paused: Start brings it back
	MachineStarting = "starting"
	MachineMissing  = "missing" // the provider has no such machine
)

// Lifecycle is a provider's handle on one machine it made. The packages under
// internal/provider implement it.
type Lifecycle interface {
	// Status asks the provider for the machine's state, one of the Machine
	// constants.
	Status(ctx context.Context) (string, error)
	// Start starts or resumes the machine. It returns when the provider says
	// it runs.
	Start(ctx context.Context) error
	// Stop stops or pauses the machine.
	Stop(ctx context.Context) error
	// Destroy deletes the machine and its disk.
	Destroy(ctx context.Context) error
	// Transport reaches the running machine.
	Transport(ctx context.Context, interactive bool) (Transport, error)
}

// Leaser is a Lifecycle whose machine pauses by itself unless a client
// renews its lease, as an E2B sandbox does.
type Leaser interface {
	// Renew keeps the machine running for d from now.
	Renew(ctx context.Context, d time.Duration) error
	// Leases says how long to keep the machine running while a session works,
	// and while none does.
	Leases() (busy, idle time.Duration)
}

var (
	providersMu sync.RWMutex
	providers   = map[string]func(Host) (Lifecycle, error){}
)

// MachineOpener opens the lifecycle of a provider-managed host.
type MachineOpener func(Host) (Lifecycle, error)

type machineOpenerKey struct{}

// WithMachineOpener returns a copy of ctx that opens provider-managed machines
// through open before falling back to the legacy global registry. The
// composition root attaches the engine's opener here so production code needs
// no init() registration (decision 0066).
func WithMachineOpener(ctx context.Context, open MachineOpener) context.Context {
	if open == nil {
		return ctx
	}
	return context.WithValue(ctx, machineOpenerKey{}, open)
}

func machineOpenerFromContext(ctx context.Context) MachineOpener {
	if ctx == nil {
		return nil
	}
	open, _ := ctx.Value(machineOpenerKey{}).(MachineOpener)
	return open
}

func isUnknownProviderErr(err error) bool {
	var ue *UserError
	if errors.As(err, &ue) && ue.Code == "unknown_provider" {
		return true
	}
	var coded interface{ ErrorCode() string }
	return errors.As(err, &coded) && coded.ErrorCode() == "unknown_provider"
}

// RegisterProvider makes a provider's machines reachable by name in the legacy
// global registry. Production code passes providers through engine.Deps and
// WithMachineOpener instead of calling this from init().
func RegisterProvider(name string, open func(Host) (Lifecycle, error)) {
	providersMu.Lock()
	defer providersMu.Unlock()
	providers[name] = open
}

func notCreatedHostError(name string) *UserError {
	return &UserError{
		Msg:  name + " was not made by `host create`",
		Hint: brand.Name + " host rm " + hostHintArg(name) + " (forgets a host you added)",
		Code: "not_created",
		Kind: KindUsage,
	}
}

func hostHintArg(name string) string {
	if ValidHostName(name) {
		return ShellQuote(name)
	}
	return "<host>"
}

// OpenMachineContext returns the lifecycle of the machine behind h, consulting
// any MachineOpener attached to ctx before the legacy global registry.
func OpenMachineContext(ctx context.Context, h Host) (Lifecycle, error) {
	if h.Machine == nil {
		return nil, notCreatedHostError(h.Name)
	}
	if open := machineOpenerFromContext(ctx); open != nil {
		lc, err := open(h)
		if err == nil || !isUnknownProviderErr(err) {
			return lc, err
		}
	}
	return OpenMachine(h)
}

// OpenMachine returns the lifecycle of the machine behind h from the legacy
// global registry.
func OpenMachine(h Host) (Lifecycle, error) {
	if h.Machine == nil {
		return nil, notCreatedHostError(h.Name)
	}
	providersMu.RLock()
	open := providers[h.Machine.Provider]
	providersMu.RUnlock()
	if open == nil {
		return nil, &UserError{Msg: fmt.Sprintf("%s was made by the %q provider, which this build does not know", h.Name, h.Machine.Provider), Hint: "Install a release of " + brand.Name + " that knows the provider.", Code: "unknown_provider"}
	}
	return open(h)
}

// ensureRunning asks the provider for the machine's state first, and starts
// or resumes it when it is stopped: wake on attach.
func ensureRunning(ctx context.Context, h Host, lc Lifecycle) error {
	st, err := lc.Status(ctx)
	if err != nil {
		return err
	}
	switch st {
	case MachineRunning:
		return nil
	case MachineMissing:
		return &UserError{
			Msg:  fmt.Sprintf("the %s machine of %s (%s) is gone", h.Machine.Provider, h.Name, h.Machine.ID),
			Hint: brand.Name + " host rm " + hostHintArg(h.Name) + " --destroy (forgets it)",
			Code: "machine_gone",
		}
	}
	if !wakeAllowed(ctx) {
		return &UserError{Msg: fmt.Sprintf("%s is %s", h.Name, st), Hint: brand.Name + " host start " + hostHintArg(h.Name) + " (an attach to one of its sessions starts it too)", Code: "host_stopped"}
	}
	if st != MachineStarting {
		if err := lc.Start(ctx); err != nil {
			return err
		}
	}
	(&SSH{Host: h, Store: explicitStoreFromContext(ctx)}).ExitMaster(ctx)
	return waitReady(ctx, h, lc, 4*time.Minute)
}

// waitReady waits until a command runs on the machine.
func waitReady(ctx context.Context, h Host, lc Lifecycle, limit time.Duration) error {
	wctx, wcancel := context.WithTimeout(ctx, limit)
	defer wcancel()
	var last error
	for wctx.Err() == nil {
		t, err := lc.Transport(wctx, false)
		if err == nil {
			pctx, cancel := context.WithTimeout(wctx, 20*time.Second)
			_, err = t.Run(pctx, "true", nil)
			cancel()
		}
		if err == nil && wctx.Err() == nil {
			return nil
		}
		if err != nil {
			last = err
		}
		if wctx.Err() != nil {
			break
		}
		timer := time.NewTimer(2 * time.Second)
		select {
		case <-wctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if last == nil {
		last = wctx.Err()
	}
	return &UserError{
		Msg:  fmt.Sprintf("%s did not answer within %s of starting: %v", h.Name, limit, last),
		Hint: brand.Name + " host status " + hostHintArg(h.Name),
		Code: "start_timeout",
	}
}
