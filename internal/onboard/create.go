package onboard

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/provider"
)

func capabilitiesFor(p provider.Provider) provider.Capabilities {
	if p == nil {
		return provider.Capabilities{}
	}
	caps, _ := provider.CapabilitiesOf(p)
	return caps
}

// PowersOffWhenIdle reports whether p's machines stop themselves with the
// helper's idle timer (VMs), rather than with a lease kept by the client
// (sandboxes), or not at all (containers).
func PowersOffWhenIdle(p provider.Provider) bool { return capabilitiesFor(p).DefaultIdleStop != "" }

// DefaultTrusted reports whether hosts created by p start trusted by default
// (decision 0062): local VMs and containers run on the user's own machine,
// whereas hosted providers such as E2B start untrusted.
func DefaultTrusted(p provider.Provider) bool { return capabilitiesFor(p).DefaultTrusted }

// CheckCreate checks a new host's name and idle time before anything is
// made, using the default Store.
func CheckCreate(p provider.Provider, req provider.Request) error {
	return CheckCreateOn(client.DefaultStore(), p, req)
}

// CheckCreateOn checks a new host's name and idle time against st before
// anything is made.
func CheckCreateOn(st *client.Store, p provider.Provider, req provider.Request) error {
	if st == nil {
		st = client.DefaultStore()
	}
	if !client.ValidHostName(req.Name) {
		return &client.UserError{Msg: fmt.Sprintf("%q cannot name a host", req.Name), Hint: "Use letters, digits, dots, dashes and underscores.", Code: "bad_name", Kind: client.KindUsage}
	}
	if err := client.CheckIdleStop(req.IdleStop); err != nil {
		return err
	}
	if _, err := st.FindHost(req.Name); err == nil {
		return &client.UserError{Msg: "there is already a host called " + req.Name, Hint: brand.Name + " host create " + p.Name() + " <another-name>", Code: "host_exists"}
	} else {
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Code != "host_not_found" {
			return err
		}
	}
	return nil
}

// Create makes a machine for a new host with p, and saves the host at once,
// so that `host destroy` can always find what was made. It does not install
// the helper: the caller connects the host next.
//
// If ctx ends while the provider works, as when the user presses Ctrl+C,
// Create deletes the machine it had begun to make, when the provider names
// machines after their hosts and no such machine was there before. If saving
// hosts.toml fails after p.Create succeeds, Create destroys the newly created
// machine so it is not orphaned.
func Create(ctx context.Context, p provider.Provider, req provider.Request) (client.Host, error) {
	st := client.StoreFromContext(ctx)
	if err := CheckCreateOn(st, p, req); err != nil {
		return client.Host{}, err
	}
	if err := st.DeleteRemovalRecord(req.Name); err != nil {
		return client.Host{}, err
	}
	caps := capabilitiesFor(p)
	probe := client.Host{Name: req.Name, Machine: &client.Machine{Provider: p.Name(), ID: provider.MachineName(req.Name)}}
	fresh := false
	if caps.NamedCleanup {
		if lc, err := p.Open(probe); err == nil {
			st, err := lc.Status(ctx)
			fresh = err == nil && st == client.MachineMissing
		}
	}
	h, err := p.Create(ctx, req)
	if err == nil {
		if h.Machine != nil {
			if h.Machine.Created == "" {
				h.Machine.Created = time.Now().UTC().Format(time.RFC3339Nano)
			}
			if req.Session != "" {
				h.Machine.Session = req.Session
			}
		}
		h.Trusted = caps.DefaultTrusted
		if req.Trusted != nil {
			h.Trusted = *req.Trusted
		}
		// The machine is made: it is saved, also when a cancel came just
		// now, so that host destroy finds it. If saving fails, destroy the
		// newly created machine so it is not orphaned.
		if saveErr := st.SaveHost(context.WithoutCancel(ctx), h); saveErr != nil {
			return client.Host{}, cleanupAfterSaveFailure(ctx, p, h, saveErr)
		}
		return h, nil
	}
	if ctx.Err() == nil {
		return client.Host{}, err
	}
	stopped := &client.UserError{Msg: fmt.Sprintf("stopped while making %s; nothing was saved", req.Name), Hint: brand.Name + " setup", Code: "cancelled", Kind: client.KindCancelled}
	switch {
	case fresh:
		// A fresh context: the user's has ended, and the clean-up must still run.
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
		defer cancel()
		var derr error
		if lc, oerr := p.Open(probe); oerr != nil {
			derr = oerr
		} else {
			derr = lc.Destroy(cctx)
		}
		if derr != nil {
			stopped.Msg = fmt.Sprintf("stopped while making %s, and the %s machine %s may be left: %v", req.Name, p.Name(), probe.Machine.ID, derr)
			stopped.Hint = "Delete it with " + p.Name() + "'s own tools."
			return client.Host{}, stopped
		}
		stopped.Msg = fmt.Sprintf("stopped while making %s; the half-made %s machine %s was deleted", req.Name, p.Name(), probe.Machine.ID)
	case !caps.NamedCleanup:
		stopped.Msg = fmt.Sprintf("stopped while making %s; if %s had begun a machine, it stops by itself when its lease ends", req.Name, p.Name())
		stopped.Hint = "Check " + p.Name() + "'s own console for a machine labelled " + req.Name + "."
	}
	return client.Host{}, stopped
}

func cleanupAfterSaveFailure(ctx context.Context, p provider.Provider, h client.Host, saveErr error) error {
	if h.Machine == nil {
		return saveErr
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	var derr error
	if lc, oerr := p.Open(h); oerr != nil {
		derr = oerr
	} else {
		derr = lc.Destroy(cctx)
	}
	if derr != nil {
		id := h.Machine.ID
		return &client.UserError{
			Msg:  fmt.Sprintf("could not save host %s (%v), and deleting the newly created %s machine %s also failed: %v", h.Name, saveErr, p.Name(), id, derr),
			Hint: fmt.Sprintf("Delete the %s machine %s with %s's own tools, then fix your host configuration and try again.", p.Name(), id, p.Name()),
			Code: "save_host_cleanup_failed",
		}
	}
	return saveErr
}

// SetIdle installs, or with "never" removes, the helper's idle timer on a
// VM that powers itself off. It returns what the helper says it did.
func SetIdle(ctx context.Context, h client.Host) (string, error) {
	return setIdleWithDefault(ctx, h, "")
}

// SetIdleFor installs or removes the helper's idle timer on h, falling back
// to p's declared DefaultIdleStop capability when h.Machine.IdleStop is empty.
func SetIdleFor(ctx context.Context, p provider.Provider, h client.Host) (string, error) {
	return setIdleWithDefault(ctx, h, capabilitiesFor(p).DefaultIdleStop)
}

func setIdleWithDefault(ctx context.Context, h client.Host, def string) (string, error) {
	if h.Machine == nil {
		return "", errors.New(h.Name + " was not made by a provider")
	}
	after := h.Machine.IdleStop
	if after == "" {
		after = def
	}
	if after == "" {
		return "", fmt.Errorf("%s has no idle-stop duration configured", h.Name)
	}
	ictx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	t, err := client.HostTransport(ictx, h, true)
	if err != nil {
		return "", err
	}
	ver := client.StoreFromContext(ictx).HelperVersionContext(ictx)
	out, err := t.Run(ictx, client.RemoteHelper(ver)+" idle setup "+after, nil)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}
