package cli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

type hookCmdKey struct{}

func withHookCommand(ctx context.Context, cmd *cobra.Command) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if cmd == nil {
		return ctx
	}
	return context.WithValue(ctx, hookCmdKey{}, cmd)
}

func hookCommandFrom(ctx context.Context) *cobra.Command {
	if ctx == nil {
		return nil
	}
	cmd, _ := ctx.Value(hookCmdKey{}).(*cobra.Command)
	return cmd
}

// resolveSelfBin returns the resolved path to the currently running client
// executable for <BRAND>_BIN, falling back to argv[0] via PATH when needed.
func resolveSelfBin() string {
	if exe, err := os.Executable(); err == nil && exe != "" {
		return exe
	}
	if len(os.Args) > 0 && os.Args[0] != "" {
		if p, err := exec.LookPath(os.Args[0]); err == nil {
			return p
		}
		return os.Args[0]
	}
	return ""
}

func isInHookEnv() bool {
	v := strings.TrimSpace(os.Getenv(brand.Env("IN_HOOK")))
	return v != "" && v != "0" && !strings.EqualFold(v, "false")
}

func cliHookRunOptions() client.HookRunOptions {
	return client.HookRunOptions{
		Env:     os.Environ(),
		BinPath: resolveSelfBin(),
		InHook:  isInHookEnv(),
	}
}

func runCLILaptopHookEvent(ctx context.Context, settings client.Settings, ev schema.AlertEvent) {
	if len(settings.Hooks) == 0 {
		return
	}
	fails := client.RunLaptopHooks(ctx, settings.Hooks, ev, cliHookRunOptions())
	if len(fails) == 0 {
		return
	}
	cmd := hookCommandFrom(ctx)
	for _, f := range fails {
		if cmd != nil {
			note(cmd, "hook_failed", f.Message())
			continue
		}
		fmt.Fprintln(ioFrom(ctx).ErrOut, shownNote(f.Message()))
	}
}

func fireCLILaptopHook(ctx context.Context, cmd *cobra.Command, settings *client.Settings, in client.HookInput) {
	a := appFrom(cmd)
	if a == nil && ctx != nil {
		a = appFromContext(ctx)
	}
	if a == nil {
		return
	}
	var s client.Settings
	if settings != nil {
		s = *settings
	} else {
		s = a.engine.Store().LoadSettings()
	}
	if len(s.Hooks) == 0 {
		return
	}
	if cmd != nil {
		ctx = withHookCommand(ctx, cmd)
	}
	a.engine.EmitLaptopEvent(ctx, s, in)
}

func fireAttachedLaptopHook(ctx context.Context, settings client.Settings, in client.HookInput) {
	if len(settings.Hooks) == 0 {
		return
	}
	if ctx != nil {
		if a, ok := ctx.Value(appKey{}).(*app); ok && a != nil {
			a.engine.EmitLaptopEvent(ctx, settings, in)
			return
		}
	}
	runCLILaptopHookEvent(ctx, settings, client.BuildHookEvent(in))
}

func attachSessionMeta(ctx context.Context, host, id, name string) schema.AlertEventSession {
	sess := schema.AlertEventSession{ID: id, Name: name}
	store := client.DefaultStore()
	if ctx != nil {
		if a, ok := ctx.Value(appKey{}).(*app); ok && a != nil {
			store = a.engine.Store()
		}
	}
	cache := store.LoadSessionCache()
	for _, cs := range cache.Sessions[host] {
		if cs.ID == id {
			if sess.Name == "" {
				sess.Name = cs.Name
			}
			sess.Agent = cs.Agent
			sess.Dir = cs.Cwd
			break
		}
	}
	return sess
}
