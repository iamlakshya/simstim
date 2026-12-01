package client

import (
	"context"
	"errors"
	"fmt"
	"os"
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

// OpenMachineContext returns the lifecycle of the machine behind h, consulting
// any MachineOpener attached to ctx before the legacy global registry.
func OpenMachineContext(ctx context.Context, h Host) (Lifecycle, error) {
	if h.Machine == nil {
		return nil, &UserError{Msg: h.Name + " was not made by `host create`", Hint: brand.Name + " host rm " + h.Name + " (forgets a host you added)", Code: "not_created", Kind: KindUsage}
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
		return nil, &UserError{Msg: h.Name + " was not made by `host create`", Hint: brand.Name + " host rm " + h.Name + " (forgets a host you added)", Code: "not_created", Kind: KindUsage}
	}
	providersMu.RLock()
	open := providers[h.Machine.Provider]
	providersMu.RUnlock()
	if open == nil {
		return nil, &UserError{Msg: fmt.Sprintf("%s was made by the %q provider, which this build does not know", h.Name, h.Machine.Provider), Hint: "Install a release of " + brand.Name + " that knows the provider.", Code: "unknown_provider"}
	}
	return open(h)
}

// RemoveWrapperConfig removes the generated SSH config for h under s.
func (s *Store) RemoveWrapperConfig(h Host) error {
	p := s.WrapperConfigPath(h)
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return &UserError{
			Msg:  fmt.Sprintf("cannot remove generated SSH config %s: %v", p, err),
			Hint: fmt.Sprintf("Remove %s and try again.", p),
			Code: "cleanup_failed",
		}
	}
	return nil
}

// RemoveWrapperConfig delegates to the default Store.
func RemoveWrapperConfig(h Host) error { return DefaultStore().RemoveWrapperConfig(h) }

// CleanupHostFiles stops the host's shared SSH connection and removes its
// private known_hosts pin and generated SSH config under s, running every step
// and reporting every error.
func (s *Store) CleanupHostFiles(ctx context.Context, h Host) error {
	if h.SSH != "" {
		(&SSH{Host: h, Store: s}).ExitMaster(ctx)
	}
	var errs []error
	if err := s.RemovePin(ctx, h.Name); err != nil {
		errs = append(errs, err)
	}
	if err := s.RemoveWrapperConfig(h); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// CleanupHostFiles delegates to the default Store.
func CleanupHostFiles(ctx context.Context, h Host) error {
	return DefaultStore().CleanupHostFiles(ctx, h)
}

// ForgetHost removes a host from hosts.toml under s, stops its shared
// connection, and removes its pinned host key, generated SSH config and removal
// record. It runs once the host's machine is gone, so it goes on after a cancel
// of ctx: a host saved with no machine would be left.
func (s *Store) ForgetHost(ctx context.Context, name string) error {
	bg := context.WithoutCancel(ctx)
	unlock, err := s.lockHostsFile(bg)
	if err != nil {
		return err
	}
	hosts, err := s.LoadHosts()
	if err != nil {
		unlock()
		return err
	}
	out := hosts[:0]
	var gone *Host
	for _, h := range hosts {
		if h.Name == name {
			c := h
			gone = &c
			continue
		}
		out = append(out, h)
	}
	if gone == nil {
		unlock()
		return &UserError{Msg: fmt.Sprintf("no host named %q", name), Hint: brand.Name + " host ls", Code: "host_not_found", Kind: KindNotFound}
	}
	if err := s.RemoveWrapperConfig(*gone); err != nil {
		unlock()
		return err
	}
	if err := s.lockedSaveHosts(context.WithoutCancel(ctx), out); err != nil {
		unlock()
		return err
	}
	unlock()
	return s.cleanupForgottenHost(bg, *gone)
}

// ForgetHost delegates to the default Store.
func ForgetHost(ctx context.Context, name string) error { return DefaultStore().ForgetHost(ctx, name) }

// Target says how h is reached, for messages: its SSH target, or its
// provider and machine.
func (h Host) Target() string {
	if h.Machine != nil && h.SSH == "" {
		return h.Machine.Provider + " " + h.Machine.ID
	}
	return h.SSH
}

type noWakeKey struct{}

// WithoutWake returns a context in which Dial does not start a stopped
// machine, but says that it is stopped. The launcher uses it for the
// connections it opens by itself.
func WithoutWake(ctx context.Context) context.Context {
	return context.WithValue(ctx, noWakeKey{}, true)
}

// WakeAllowed reports whether ctx permits Dial to wake a stopped host
// (false when ctx was wrapped with WithoutWake).
func WakeAllowed(ctx context.Context) bool {
	return wakeAllowed(ctx)
}

func wakeAllowed(ctx context.Context) bool {
	v, _ := ctx.Value(noWakeKey{}).(bool)
	return !v
}

type noInstallKey struct{}

// WithoutInstall returns a context in which Dial does not install or prune a
// missing or older helper on a saved host; it returns a helper_missing or
// helper_outdated error pointing to `host upgrade` instead.
func WithoutInstall(ctx context.Context) context.Context {
	return context.WithValue(ctx, noInstallKey{}, true)
}

func installAllowed(ctx context.Context) bool {
	v, _ := ctx.Value(noInstallKey{}).(bool)
	return !v
}

type noInputKey struct{}

// WithoutInput returns a context in which nothing asks the user: every
// connection runs SSH with BatchMode=yes, so that SSH asks for no password,
// passphrase, host key or touch, and SSH's own messages stay out of the
// terminal. A command with input off runs in it
// (docs/contributing/cli-spec.md 6.1).
func WithoutInput(ctx context.Context) context.Context {
	return context.WithValue(ctx, noInputKey{}, true)
}

// InputAllowed reports whether something may ask the user in ctx: SSH, or a
// command of the user's own, such as a token command.
func InputAllowed(ctx context.Context) bool {
	v, _ := ctx.Value(noInputKey{}).(bool)
	return !v
}

// NewSSH is the SSH transport to h. It may ask the user (a password, a host
// key) only when interactive is set and input is allowed in ctx: with
// input off, it runs with BatchMode=yes.
func NewSSH(ctx context.Context, h Host, interactive bool) *SSH {
	return &SSH{
		Host:        h,
		Store:       explicitStoreFromContext(ctx),
		Interactive: interactive && InputAllowed(ctx),
	}
}

// route is how to reach a host: its transport, and the lifecycle of its
// machine when a provider made it.
type route struct {
	t  Transport
	lc Lifecycle
}

func routeTo(ctx context.Context, h Host, interactive bool) (route, error) {
	interactive = interactive && InputAllowed(ctx)
	if h.Machine == nil {
		if err := ensureSavedHostPinned(ctx, h, interactive); err != nil {
			return route{}, err
		}
		return route{t: NewSSH(ctx, h, interactive)}, nil
	}
	lc, err := OpenMachineContext(ctx, h)
	if err != nil {
		return route{}, err
	}
	if err := ensureRunning(ctx, h, lc); err != nil {
		return route{}, err
	}
	t, err := lc.Transport(ctx, interactive)
	if err != nil {
		return route{}, err
	}
	if s, ok := t.(*SSH); ok {
		if err := ensureSavedHostPinned(ctx, s.Host, interactive); err != nil {
			return route{}, err
		}
	}
	return route{t: t, lc: lc}, nil
}

// ensureSavedHostPinned pins a host that was saved before host-key pinning
// existed, on its next connection, before the bridge starts.
func ensureSavedHostPinned(ctx context.Context, h Host, interactive bool) error {
	st := storeFromContext(ctx)
	if h.SSH == "" || st.HasPin(h.Name) {
		return nil
	}
	saved, err := hasSavedHost(st, h.Name)
	if err != nil {
		return err
	}
	if !saved {
		return nil
	}
	_, err = PinHostKey(ctx, h, PinOptions{
		AcceptFirstUse: h.Machine != nil,
		Interactive:    interactive,
	})
	var ue *UserError
	if errors.As(err, &ue) && ue.Kind == KindNeedsAnswer {
		ue.Hint = fmt.Sprintf("%s host rekey %s --host-key SHA256:… --confirm %s", brand.Name, h.Name, h.Name)
	}
	return err
}

func hasSavedHost(st *Store, name string) (bool, error) {
	hosts, err := st.LoadHosts()
	if err != nil {
		return false, err
	}
	for _, h := range hosts {
		if h.Name == name {
			return true, nil
		}
	}
	return false, nil
}

// HostTransport returns the transport to h. A machine that a provider made
// is started first if it is stopped.
func HostTransport(ctx context.Context, h Host, interactive bool) (Transport, error) {
	r, err := routeTo(ctx, h, interactive)
	return r.t, err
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
			Hint: brand.Name + " host rm " + ShellQuote(h.Name) + " --destroy (forgets it)",
			Code: "machine_gone",
		}
	}
	if !wakeAllowed(ctx) {
		return &UserError{Msg: fmt.Sprintf("%s is %s", h.Name, st), Hint: brand.Name + " host start " + h.Name + " (an attach to one of its sessions starts it too)", Code: "host_stopped"}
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
	deadline := time.Now().Add(limit)
	var last error
	for time.Now().Before(deadline) {
		t, err := lc.Transport(ctx, false)
		if err == nil {
			pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			_, err = t.Run(pctx, "true", nil)
			cancel()
		}
		if err == nil {
			return nil
		}
		last = err
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return &UserError{
		Msg:  fmt.Sprintf("%s did not answer within %s of starting: %v", h.Name, limit, last),
		Hint: brand.Name + " host status " + h.Name,
		Code: "start_timeout",
	}
}
