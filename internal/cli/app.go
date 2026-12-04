package cli

import (
	"context"
	"fmt"
	"sync"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/provider"
	"github.com/iamlakshya/simstim/internal/screen"
)

// app is the CLI's composition root (decision 0066): it builds the client
// Store, providers, local session hooks and shared Engine once and threads
// them through the Cobra command tree without init() side effects.
type app struct {
	engine         *engine.Engine
	hooks          localSessionHooks
	configWarnOnce sync.Once
}

type appKey struct{}

// newApp constructs an app from explicit engine dependencies and optional CLI
// local-session hooks. Zero fields default cleanly to the built-in wiring.
func newApp(deps engine.Deps, hooks localSessionHooks) *app {
	if deps.Store == nil {
		deps.Store = client.DefaultStore()
	}
	if deps.Providers == nil {
		deps.Providers = currentProviders()
	}
	if deps.RenderScreen == nil {
		deps.RenderScreen = screen.RenderPlain
	}
	resolvedHooks := mergeLocalHooks(defaultLocalSessionHooks(), hooks)
	if isZeroEngineHooks(deps.LocalHooks) {
		deps.LocalHooks = resolvedHooks.toEngine(nil)
	}
	if deps.OnLaptopEvent == nil {
		deps.OnLaptopEvent = runCLILaptopHookEvent
	}
	return &app{
		engine: engine.New(deps),
		hooks:  resolvedHooks,
	}
}

// defaultApp builds the standard CLI composition root from the process
// environment, built-in providers and default local-session hooks.
func defaultApp() *app {
	return newApp(engine.Deps{
		Store:     client.DefaultStore(),
		Providers: currentProviders(),
	}, activeLocalHooks)
}

func isZeroEngineHooks(h engine.LocalHooks) bool {
	return h.PrepareMirror == nil && h.PrepareResume == nil && h.StartSync == nil && h.PostAttach == nil
}

// withApp attaches a and its machine opener to ctx so downstream client calls
// (such as client.Dial and client.OpenMachineContext) resolve providers through
// a.engine without any global init() registry.
func withApp(ctx context.Context, a *app) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if a == nil {
		return ctx
	}
	ctx = context.WithValue(ctx, appKey{}, a)
	ctx = client.WithStore(ctx, a.engine.Store())
	return client.WithMachineOpener(ctx, a.engine.OpenMachine)
}

func appFromContext(ctx context.Context) *app {
	if ctx != nil {
		if a, ok := ctx.Value(appKey{}).(*app); ok && a != nil {
			return a
		}
	}
	return defaultApp()
}

func appFrom(cmd *cobra.Command) *app {
	if cmd != nil {
		if a := appFromContext(cmd.Context()); a != nil {
			return a
		}
	}
	return defaultApp()
}

func appAttached(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	a, ok := ctx.Value(appKey{}).(*app)
	return ok && a != nil
}

// attachApp ensures every runnable command and PersistentPreRunE hook under
// root receives a and its machine opener on cmd.Context(), even when callers
// invoke Root().Execute* directly without going through Main.
func attachApp(root *cobra.Command, a *app) {
	if a == nil {
		return
	}
	ensureApp := func(cmd *cobra.Command) {
		ctx := cmd.Context()
		if !appAttached(ctx) {
			ctx = withApp(ctx, a)
		}
		cmd.SetContext(withHookCommand(ctx, cmd))
	}
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if origPre := c.PersistentPreRunE; origPre != nil {
			c.PersistentPreRunE = func(cmd *cobra.Command, args []string) error {
				ensureApp(cmd)
				return origPre(cmd, args)
			}
		}
		if orig := c.RunE; orig != nil {
			c.RunE = func(cmd *cobra.Command, args []string) error {
				ensureApp(cmd)
				return orig(cmd, args)
			}
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(root)
}

func providersOf(cmd *cobra.Command) []provider.Provider {
	return appFrom(cmd).engine.Providers()
}

func storeOf(cmd *cobra.Command) *client.Store {
	return appFrom(cmd).engine.Store()
}

func localHooksFor(cmd *cobra.Command) localSessionHooks {
	return appFrom(cmd).hooks
}

func attachedApp(ctx context.Context) *app {
	if ctx == nil {
		return nil
	}
	a, _ := ctx.Value(appKey{}).(*app)
	return a
}

func emitBrokenConfigNote(ctx context.Context, cmd *cobra.Command, warn string) {
	msg := warn + ". Run " + brand.Name + " config check to see where."
	if cmd != nil {
		note(cmd, "bad_config", msg)
		return
	}
	fmt.Fprintln(ioFrom(ctx).ErrOut, shownNote(msg))
}

func (a *app) warnBrokenConfigOnce(ctx context.Context, cmd *cobra.Command, warn string) {
	if warn == "" {
		return
	}
	a.configWarnOnce.Do(func() {
		emitBrokenConfigNote(ctx, cmd, warn)
	})
}

func loadSettingsContext(ctx context.Context, cmd *cobra.Command) client.Settings {
	if cmd != nil && ctx == nil {
		ctx = cmd.Context()
	}
	a := attachedApp(ctx)
	var st *client.Store
	if a != nil {
		st = a.engine.Store()
	} else {
		st = client.StoreFromContext(ctx)
	}
	s, warn := st.LoadSettingsChecked()
	if warn != "" {
		if a != nil {
			a.warnBrokenConfigOnce(ctx, cmd, warn)
		} else {
			emitBrokenConfigNote(ctx, cmd, warn)
		}
	}
	return s
}

func loadSettingsFor(cmd *cobra.Command) client.Settings {
	return loadSettingsContext(cmd.Context(), cmd)
}

func loadCompletionSettings(cmd *cobra.Command) client.Settings {
	s, warn := storeOf(cmd).LoadSettingsChecked()
	if warn != "" {
		client.DebugLog().Warn("cannot read config.toml for shell completion", "warn", warn)
	}
	return s
}
