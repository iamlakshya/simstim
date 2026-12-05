package client

import (
	"context"
	"errors"
	"fmt"

	"github.com/iamlakshya/simstim/internal/brand"
)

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

// InstallAllowed reports whether ctx permits Dial to install or prune a
// missing or older helper (false when ctx was wrapped with WithoutInstall).
func InstallAllowed(ctx context.Context) bool {
	return installAllowed(ctx)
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
		if s.Store == nil {
			if st := explicitStoreFromContext(ctx); st != nil {
				cp := *s
				cp.Store = st
				t = &cp
			}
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
		q := ShellWord(h.Name)
		ue.Hint = fmt.Sprintf("%s host rekey %s --host-key SHA256:… --confirm %s", brand.Name, q, q)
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
