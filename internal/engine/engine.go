// Package engine holds the client's shared use cases, independent of Cobra,
// Bubble Tea and any terminal (decision 0066). Adapters (the CLI, the
// launcher, the stdio API and MCP) build one Engine from a composition root,
// pass typed requests and an Observer, and render the results and errors.
package engine

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/provider"
	"github.com/iamlakshya/simstim/internal/schema"
)

// MirrorPlan holds the prepared workspace mirroring, path and settings data
// for a local-folder agent start (decision 0061).
type MirrorPlan struct {
	Cwd          string
	DefaultName  string
	PrepareArgs  func(a *client.NewArgs)
	StartSession func(ctx context.Context, conn *client.Conn, h client.Host, a client.NewArgs) (*client.Session, error)
	Resources    *StartSessionResources
	Cleanup      func()
}

// CleanupPlan runs p.Cleanup and p.Resources.Cleanup if non-nil.
func (p *MirrorPlan) CleanupPlan() {
	if p == nil {
		return
	}
	if p.Cleanup != nil {
		p.Cleanup()
	}
	if p.Resources != nil {
		p.Resources.Cleanup()
	}
}

// SyncHandle represents a live two-way folder sync session running while
// attached to a local-folder session.
type SyncHandle interface {
	Stop(ctx context.Context) error
}

// AttachOutcome describes how a local-folder attach ended so post-attach hooks
// know whether the user detached or the agent exited.
type AttachOutcome struct {
	Host        client.Host
	Session     client.Session
	LaptopDir   string
	Agent       agents.Agent
	PullMode    string
	SyncEnabled bool
	Detached    bool
	Ended       bool
	ExitCode    int
}

// LocalHooks wires laptop-side mirroring, sync and post-attach actions through
// Deps from the composition root instead of init() or package globals.
type LocalHooks struct {
	PrepareMirror func(ctx context.Context, obs Observer, h client.Host, settings client.Settings, agent agents.Agent, laptopDir string) (*MirrorPlan, error)
	PrepareResume func(ctx context.Context, obs Observer, h client.Host, agent agents.Agent, laptopDir string, args *client.ResumeArgs) error
	StartSync     func(ctx context.Context, obs Observer, h client.Host, s client.Session, laptopDir string) (SyncHandle, error)
	PostAttach    func(ctx context.Context, obs Observer, out AttachOutcome) error
}

// Deps holds the explicit dependencies wired once by the composition root.
type Deps struct {
	// Store owns config, hosts, cache and state under explicit roots.
	// Nil defaults to client.DefaultStore().
	Store *client.Store
	// Providers lists the machine providers (such as lima, docker, e2b)
	// passed in from the composition root without init() registration.
	Providers []provider.Provider
	// LocalHooks supplies laptop-side mirror, sync and post-attach hooks.
	LocalHooks LocalHooks
	// Clock returns the current time. Nil defaults to time.Now.
	Clock func() time.Time
	// Dial opens a host session connection. Nil defaults to client.Dial
	// with e's OpenMachine context attached.
	Dial func(ctx context.Context, h client.Host, interactive bool) (SessionConn, error)
	// RuntimeManifest supplies the pinned sandbox runtime manifest used for
	// on-use runtime checks. Nil defaults to client.DefaultRuntimeManifest.
	RuntimeManifest func() api.RuntimeManifest
	// WatchHostEvents opens a single-host event stream. Nil defaults to
	// client.WatchEvents with e's Store and OpenMachine context attached.
	WatchHostEvents func(ctx context.Context, h client.Host, args api.EventsWatchArgs, emit func(api.WatchEvent) error) error
	// RenderScreen renders raw terminal output bytes from Peek into plain-text
	// screen lines. Nil defaults to screen.RenderPlain.
	RenderScreen func(data []byte, cols, rows int) []string
	// OnLaptopEvent notifies the adapter when a client-side session event
	// occurs (such as start), so laptop hooks run consistently across adapters
	// without reading process globals inside engine.
	OnLaptopEvent func(ctx context.Context, settings client.Settings, ev schema.AlertEvent)
}

// Engine is the shared core constructed once from Deps. It holds no global
// mutable state; two Engines with distinct Deps can run concurrently in one
// process.
type Engine struct {
	store           *client.Store
	providers       []provider.Provider
	providersByName map[string]provider.Provider
	hooks           LocalHooks
	clock           func() time.Time
	dial            func(ctx context.Context, h client.Host, interactive bool) (SessionConn, error)
	runtimeManifest func() api.RuntimeManifest
	watchHostEvents func(ctx context.Context, h client.Host, args api.EventsWatchArgs, emit func(api.WatchEvent) error) error
	renderScreen    func(data []byte, cols, rows int) []string
	onLaptopEvent   func(ctx context.Context, settings client.Settings, ev schema.AlertEvent)
	pinHostFn       func(ctx context.Context, h client.Host, opts client.PinOptions) (client.PinResult, error)
}

// New builds an Engine from deps without touching process-wide registries or
// environment variables when deps.Store is supplied.
func New(deps Deps) *Engine {
	store := deps.Store
	if store == nil {
		store = client.DefaultStore()
	}
	clock := deps.Clock
	if clock == nil {
		clock = time.Now
	}
	provs := make([]provider.Provider, 0, len(deps.Providers))
	byName := make(map[string]provider.Provider, len(deps.Providers))
	for _, p := range deps.Providers {
		if p == nil {
			continue
		}
		provs = append(provs, p)
		byName[p.Name()] = p
	}
	return &Engine{
		store:           store,
		providers:       provs,
		providersByName: byName,
		hooks:           deps.LocalHooks,
		clock:           clock,
		dial:            deps.Dial,
		runtimeManifest: deps.RuntimeManifest,
		watchHostEvents: deps.WatchHostEvents,
		renderScreen:    deps.RenderScreen,
		onLaptopEvent:   deps.OnLaptopEvent,
	}
}

// Store returns the Engine's Store.
func (e *Engine) Store() *client.Store { return e.store }

// Providers returns a copy of the providers wired into e.
func (e *Engine) Providers() []provider.Provider {
	out := make([]provider.Provider, len(e.providers))
	copy(out, e.providers)
	return out
}

// Provider finds a wired provider by name, returning a typed not-found Error
// naming the available providers when none matches.
func (e *Engine) Provider(name string) (provider.Provider, error) {
	if p, ok := e.providersByName[name]; ok {
		return p, nil
	}
	names := make([]string, len(e.providers))
	for i, p := range e.providers {
		names[i] = p.Name()
	}
	hint := "Check the installed providers."
	if len(names) > 0 {
		hint = "Use one of: " + strings.Join(names, ", ") + "."
	}
	return nil, &Error{
		Code:    "provider_not_found",
		Kind:    client.KindNotFound,
		Message: fmt.Sprintf("no provider called %q", name),
		Try:     Try{Text: hint},
	}
}

// OpenMachine returns the lifecycle of the provider-managed machine behind h,
// using only the providers wired into e.
func (e *Engine) OpenMachine(h client.Host) (client.Lifecycle, error) {
	if h.Machine == nil {
		q := client.ShellQuote(h.Name)
		return nil, &Error{
			Code:    "not_created",
			Kind:    client.KindUsage,
			Message: h.Name + " was not made by `host create`",
			Try:     Try{Action: "host rm", Args: []string{q}, Text: brand.Name + " host rm " + q + " (forgets a host you added)"},
		}
	}
	p, ok := e.providersByName[h.Machine.Provider]
	if !ok {
		return nil, &Error{
			Code:    "unknown_provider",
			Kind:    client.KindFailed,
			Message: fmt.Sprintf("%s was made by the %q provider, which this build does not know", h.Name, h.Machine.Provider),
			Try:     Try{Text: "Install a release of " + brand.Name + " that knows the provider."},
		}
	}
	return p.Open(h)
}

// LocalHooks returns the laptop-side hooks wired into e.
func (e *Engine) LocalHooks() LocalHooks { return e.hooks }

// Now returns the current time from e's clock.
func (e *Engine) Now() time.Time { return e.clock() }

type laptopEventSinkKey struct{}

// LaptopEventSink handles a client-side laptop hook event.
type LaptopEventSink func(ctx context.Context, settings client.Settings, ev schema.AlertEvent)

// WithLaptopEventSink overrides Engine's OnLaptopEvent callback for ctx (for
// example, so the Bubble Tea launcher routes hook warnings into toasts instead
// of writing to stderr while alt-screen is active).
func WithLaptopEventSink(ctx context.Context, fn LaptopEventSink) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, laptopEventSinkKey{}, fn)
}

func laptopEventSinkFrom(ctx context.Context) LaptopEventSink {
	if ctx == nil {
		return nil
	}
	fn, _ := ctx.Value(laptopEventSinkKey{}).(LaptopEventSink)
	return fn
}

// EmitLaptopEvent builds a schema.AlertEvent from in (filling Time from e's
// clock when zero) and delivers it to any context sink or the adapter's
// OnLaptopEvent callback.
func (e *Engine) EmitLaptopEvent(ctx context.Context, settings client.Settings, in client.HookInput) {
	if e == nil || len(settings.Hooks) == 0 {
		return
	}
	fn := laptopEventSinkFrom(ctx)
	if fn == nil {
		fn = e.onLaptopEvent
	}
	if fn == nil {
		return
	}
	if in.Time.IsZero() {
		in.Time = e.Now()
	}
	fn(ctx, settings, client.BuildHookEvent(in))
}

func (e *Engine) dialSession(ctx context.Context, h client.Host, interactive bool) (SessionConn, error) {
	if e.dial != nil {
		return e.dial(ctx, h, interactive)
	}
	return client.Dial(e.clientCtx(ctx), h, interactive)
}

func (e *Engine) getRuntimeManifest(override func() api.RuntimeManifest) api.RuntimeManifest {
	if override != nil {
		return override()
	}
	if e.runtimeManifest != nil {
		return e.runtimeManifest()
	}
	return client.DefaultRuntimeManifest()
}
