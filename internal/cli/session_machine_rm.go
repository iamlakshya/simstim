package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

// rollbackSessionMachine destroys a per-session machine created during a
// failed or cancelled `new --machine` and forgets its host entry. The caller
// must hold st.LockHost(h.Name). If destroy fails, the host entry stays in
// hosts.toml marked `machine` for `host rm`. If destroy succeeds but forgetting
// hosts.toml fails, rollback returns the cleanup error without printing so the
// caller combines it once with the primary failure.
func rollbackSessionMachine(ctx context.Context, cmd *cobra.Command, h client.Host) error {
	err := appFromContext(ctx).engine.DestroySessionMachineLocked(ctx, h)
	if err == nil {
		return nil
	}
	var engErr *engine.Error
	if errors.As(err, &engErr) && engErr.Code == "cleanup_failed" {
		return err
	}
	printLeftoverSessionMachine(cmd, h, err)
	return nil
}

func newRollbackCleanupError(cmd *cobra.Command, h client.Host, cause, cleanErr error) error {
	causeRep := describe(cause, cmd)
	cleanRep := describe(cleanErr, cmd)
	cleanName := shown(h.Name)
	prov, id := "", ""
	if h.Machine != nil {
		prov, id = shown(h.Machine.Provider), shown(h.Machine.ID)
	}
	rep := causeRep
	rep.bare = false
	rep.user = true
	rep.msg = fmt.Sprintf(
		"%s; destroyed %s (%s %s), but could not forget %s: %s",
		strings.TrimSuffix(causeRep.msg, "."),
		cleanName, prov, id, cleanName, client.CleanLine(cleanRep.msg),
	)
	forgetHint := fmt.Sprintf("Run %s host rm %s to remove the leftover entry.", brand.Name, client.ShellQuote(cleanName))
	if rep.try == "" {
		rep.try = forgetHint
	} else {
		rep.try = strings.TrimSuffix(rep.try, ".") + ". " + forgetHint
	}
	return &combinedReportError{
		rep:      rep,
		primary:  cause,
		cleanErr: cleanErr,
	}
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

func sameSessionMachine(a, b client.Host) bool {
	if a.Machine == nil || b.Machine == nil {
		return false
	}
	return a.Machine.Provider == b.Machine.Provider && a.Machine.ID == b.Machine.ID
}

// destroySessionMachine destroys h's provider machine (treating an already-gone
// machine as success) and forgets h from hosts.toml (spec 21.8 step 9).
func destroySessionMachine(ctx context.Context, cmd *cobra.Command, h client.Host) error {
	if err := appFromContext(ctx).engine.DestroySessionMachine(ctx, h); err != nil {
		return err
	}
	if !jsonOn(cmd) {
		say(cmd, "Destroyed %s machine %s and forgot %s.\n", shown(h.Machine.Provider), shown(h.Machine.ID), shown(h.Name))
	}
	return nil
}

func sessionMachineOwnerID(st *client.Store, h client.Host) string {
	return engine.SessionMachineOwnerID(st, h)
}
func isMachineGoneError(err error) bool {
	var ue *client.UserError
	return errors.As(err, &ue) && ue.Code == "machine_gone"
}

// rmGoneSessionMachine forgets a per-session machine whose provider machine
// was already removed, provided a matches the machine's session (spec 21.8 step 9).
func rmGoneSessionMachine(ctx context.Context, cmd *cobra.Command, a address, yes bool) error {
	st := client.StoreFromContext(ctx)
	h := a.host
	m := h.Machine
	ownerID := sessionMachineOwnerID(st, h)
	if !matchesGoneSessionMachine(st, h, a, ownerID) {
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
		if err := confirmRmGoneSessionMachine(ctx, cmd, h, id, name); err != nil {
			return err
		}
	}
	if err := forgetGoneSessionMachineLocked(ctx, st, h, ownerID); err != nil {
		return err
	}
	if jsonOn(cmd) {
		return printJSONCmd(cmd, mapRemoveResult(h.Name, client.Session{ID: id, Name: name}, api.DeleteResult{Deleted: true}))
	}
	say(cmd, "Forgot %s (%s machine %s was already gone).\n", shown(h.Name), shown(m.Provider), shown(m.ID))
	return nil
}

func matchesGoneSessionMachine(st *client.Store, h client.Host, a address, ownerID string) bool {
	m := h.Machine
	switch {
	case a.byID:
		return ownerID != "" && a.ref == ownerID
	case a.ref == m.Session || (ownerID != "" && a.ref == ownerID):
		return true
	default:
		// Also match a cached session on h (for example after a rename).
		cache := st.LoadSessionCache()
		for _, s := range cache.Sessions[h.Name] {
			if s.ID == a.ref || s.Name == a.ref {
				return true
			}
		}
		return false
	}
}

func confirmRmGoneSessionMachine(ctx context.Context, cmd *cobra.Command, h client.Host, id, name string) error {
	p := sessionPrompts(cmd, h.Name, id)
	if allowOldRmWithoutYes(cmd, p) {
		return nil
	}
	where := shown(name) + " on " + shown(h.Name)
	ok, err := p.confirm(ctx, qDelete, fmt.Sprintf("Forget %s?\nThe %s machine %s is already gone.\nForget it?", where, shown(h.Machine.Provider), shown(h.Machine.ID)), "a yes to delete "+where)
	if err != nil {
		return err
	}
	if !ok {
		return cancelled()
	}
	return nil
}

func forgetGoneSessionMachineLocked(ctx context.Context, st *client.Store, h client.Host, ownerID string) error {
	unlock, err := st.LockHost(ctx, h.Name, "rm")
	if err != nil {
		return err
	}
	defer unlock()

	cur, err := st.FindHost(h.Name)
	var ue *client.UserError
	switch {
	case err == nil:
		if !sameSessionMachine(h, cur) {
			return &client.UserError{
				Msg:  h.Name + " changed before its gone per-session machine could be forgotten",
				Hint: brand.Name + " host show " + client.ShellQuote(h.Name),
				Code: "host_changed",
				Kind: client.KindFailed,
			}
		}
		if ferr := st.ForgetHostIfUnchanged(context.WithoutCancel(ctx), cur); ferr != nil {
			var fue *client.UserError
			if !errors.As(ferr, &fue) || fue.Code != "host_not_found" {
				return ferr
			}
		}
		var ids []string
		if ownerID != "" {
			ids = append(ids, ownerID)
			_ = st.ForgetFolderSessionsByID(h.Name, ownerID)
		}
		cache := st.LoadSessionCache()
		for _, s := range slices.Clone(cache.Sessions[h.Name]) {
			ids = append(ids, s.ID)
			_ = st.ForgetFolderSessionsByID(h.Name, s.ID)
		}
		st.ForgetSessions(h.Name, ids)
		return nil
	case errors.As(err, &ue) && ue.Code == "host_not_found":
		return nil
	default:
		return err
	}
}
