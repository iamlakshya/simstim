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
	_ = storeOf(cmd).ForgetHost(bg, h.Name)
}

func printLeftoverSessionMachine(cmd *cobra.Command, h client.Host, err error) {
	errText := ""
	if err != nil {
		errText = client.CleanLine(err.Error())
	}
	cleanName := shown(h.Name)
	if cmd != nil && jsonOn(cmd) {
		note(cmd, "machine_leftover", fmt.Sprintf(
			"Could not destroy %s (%s %s): %s. It stays in `host ls` marked `machine`. Try: %s host rm %s --destroy",
			cleanName, shown(h.Machine.Provider), shown(h.Machine.ID), errText, brand.Name, client.ShellQuote(cleanName),
		))
		return
	}
	fmt.Fprintf(ioOf(cmd).ErrOut, "Could not destroy %s (%s %s): %s. It stays in `host ls` marked `machine`.\nTry: %s host rm %s --destroy\n",
		cleanName, shown(h.Machine.Provider), shown(h.Machine.ID), errText, brand.Name, client.ShellQuote(cleanName))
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
	if err := storeOf(cmd).ForgetHost(dctx, h.Name); err != nil {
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

func sessionMachineOwnerID(st *client.Store, h client.Host) string {
	if !h.IsSessionMachine() {
		return ""
	}
	if id := strings.TrimSpace(h.Machine.SessionID); id != "" {
		return id
	}
	return st.LoadSessionMachineOwner(h.Name)
}

func sessionMachineOwnsSession(st *client.Store, h client.Host, s *client.Session) bool {
	if !h.IsSessionMachine() || s == nil {
		return false
	}
	if id := sessionMachineOwnerID(st, h); id != "" {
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
	st := storeOf(cmd)
	h := a.host
	m := h.Machine
	ownerID := sessionMachineOwnerID(st, h)
	matched := false
	switch {
	case a.byID:
		matched = ownerID != "" && a.ref == ownerID
	case a.ref == m.Session || (ownerID != "" && a.ref == ownerID):
		matched = true
	default:
		// Also match a cached session on h (for example after a rename).
		cache := st.LoadSessionCache()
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
	id := ownerID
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
	var ids []string
	if ownerID != "" {
		ids = append(ids, ownerID)
		_ = client.ForgetFolderSessionsByID(h.Name, ownerID)
	}
	cache := st.LoadSessionCache()
	for _, s := range slices.Clone(cache.Sessions[h.Name]) {
		ids = append(ids, s.ID)
		_ = client.ForgetFolderSessionsByID(h.Name, s.ID)
	}
	st.ForgetSessions(h.Name, ids)
	if err := st.ForgetHost(context.WithoutCancel(ctx), h.Name); err != nil {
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
