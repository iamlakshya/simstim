package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

// rollbackSessionMachine destroys a per-session machine created during a
// failed or cancelled `new --machine` and forgets its host entry. If destroy
// fails, the host entry stays in hosts.toml marked `machine` for `host rm`.
func rollbackSessionMachine(ctx context.Context, cmd *cobra.Command, h client.Host) {
	bg, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	lc, err := client.OpenMachineContext(bg, h)
	if err != nil {
		printLeftoverSessionMachine(cmd, h, err)
		return
	}
	if err := destroyMachineIgnoringMissing(bg, lc); err != nil {
		printLeftoverSessionMachine(cmd, h, err)
		return
	}
	_ = client.ForgetHost(bg, h.Name)
}

func printLeftoverSessionMachine(cmd *cobra.Command, h client.Host, err error) {
	if cmd != nil && jsonOn(cmd) {
		note(cmd, "machine_leftover", fmt.Sprintf(
			"Could not destroy %s (%s %s): %v. It stays in `host ls` marked `machine`. Try: %s host rm %s --destroy",
			h.Name, h.Machine.Provider, h.Machine.ID, err, brand.Name, client.ShellQuote(h.Name),
		))
		return
	}
	fmt.Fprintf(ioOf(cmd).ErrOut, "Could not destroy %s (%s %s): %v. It stays in `host ls` marked `machine`.\nTry: %s host rm %s --destroy\n",
		h.Name, h.Machine.Provider, h.Machine.ID, err, brand.Name, client.ShellQuote(h.Name))
}

func destroyMachineIgnoringMissing(ctx context.Context, lc client.Lifecycle) error {
	st, stErr := lc.Status(ctx)
	if stErr == nil && st == client.MachineMissing {
		return nil
	}
	if err := lc.Destroy(ctx); err != nil {
		if st2, stErr2 := lc.Status(ctx); stErr2 == nil && st2 == client.MachineMissing {
			return nil
		}
		return err
	}
	return nil
}

// destroySessionMachine destroys h's provider machine (treating an already-gone
// machine as success) and forgets h from hosts.toml (spec 21.8 step 9).
func destroySessionMachine(ctx context.Context, cmd *cobra.Command, h client.Host) error {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	lc, err := client.OpenMachineContext(dctx, h)
	if err != nil {
		return err
	}
	if err := destroyMachineIgnoringMissing(dctx, lc); err != nil {
		return err
	}
	if err := client.ForgetHost(dctx, h.Name); err != nil {
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Code != "host_not_found" {
			return err
		}
	}
	if !jsonOn(cmd) {
		say(cmd, "Destroyed %s machine %s and forgot %s.\n", shown(h.Machine.Provider), shown(h.Machine.ID), shown(h.Name))
	}
	return nil
}

func sessionMachineOwnsSession(h client.Host, s *client.Session) bool {
	if !h.IsSessionMachine() || s == nil {
		return false
	}
	if id := strings.TrimSpace(h.Machine.SessionID); id != "" {
		return s.ID == id
	}
	return s.Name == h.Machine.Session
}

func isMachineGoneError(err error) bool {
	var ue *client.UserError
	return errors.As(err, &ue) && ue.Code == "machine_gone"
}

// rmGoneSessionMachine forgets a per-session machine whose provider machine
// was already removed, provided a matches the machine's session (spec 21.8 step 9).
func rmGoneSessionMachine(ctx context.Context, cmd *cobra.Command, a address, yes bool) error {
	h := a.host
	m := h.Machine
	matched := false
	switch {
	case a.byID:
		matched = m.SessionID != "" && a.ref == m.SessionID
	case a.ref == m.Session || (m.SessionID != "" && a.ref == m.SessionID):
		matched = true
	default:
		// Also match a cached session on h (for example after a rename).
		cache := client.LoadSessionCache()
		for _, s := range cache.Sessions[h.Name] {
			if s.ID == a.ref || s.Name == a.ref {
				matched = true
				break
			}
		}
	}
	if !matched {
		return &client.UserError{
			Msg:  fmt.Sprintf("no session %q on %s", a.ref, h.Name),
			Hint: lsOf(h.Name),
			Code: "session_not_found",
			Kind: client.KindNotFound,
		}
	}
	id := m.SessionID
	if id == "" {
		id = m.Session
	}
	name := m.Session
	if name == "" {
		name = id
	}
	if !yes {
		p := sessionPrompts(cmd, h.Name, id)
		if !p.on && !jsonOn(cmd) && oldRmWithoutYes != nil {
			warnOld(cmd, oldRmWithoutYes)
		} else {
			where := shown(name) + " on " + shown(h.Name)
			ok, err := p.confirm(ctx, qDelete, fmt.Sprintf("Forget %s?\nThe %s machine %s is already gone.\nForget it?", where, shown(m.Provider), shown(m.ID)), "a yes to delete "+where)
			if err != nil {
				return err
			}
			if !ok {
				return cancelled()
			}
		}
	}
	if m.SessionID != "" {
		client.ForgetSession(h.Name, m.SessionID)
		_ = client.ForgetFolderSessionsByID(h.Name, m.SessionID)
	}
	cache := client.LoadSessionCache()
	for _, s := range slices.Clone(cache.Sessions[h.Name]) {
		client.ForgetSession(h.Name, s.ID)
		_ = client.ForgetFolderSessionsByID(h.Name, s.ID)
	}
	if err := client.ForgetHost(context.WithoutCancel(ctx), h.Name); err != nil {
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Code != "host_not_found" {
			return err
		}
	}
	if jsonOn(cmd) {
		return printJSONCmd(cmd, mapRemoveResult(h.Name, client.Session{ID: id, Name: name}, api.DeleteResult{Deleted: true}))
	}
	say(cmd, "Forgot %s (%s machine %s was already gone).\n", shown(h.Name), shown(m.Provider), shown(m.ID))
	return nil
}
