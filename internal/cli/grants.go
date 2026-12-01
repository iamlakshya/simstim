package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

type hostIdentitySnapshot struct {
	host       client.Host
	hasPin     bool
	pinFPs     []string
	pinReadErr bool
}

func snapshotHostIdentity(st *client.Store, h client.Host) hostIdentitySnapshot {
	snap := hostIdentitySnapshot{
		host:   cloneHost(h),
		hasPin: st.HasPin(h.Name),
	}
	if snap.hasPin {
		fps, err := st.PinnedFingerprints(h.Name)
		if err != nil {
			snap.pinReadErr = true
		} else {
			snap.pinFPs = slices.Clone(fps)
		}
	}
	return snap
}

func hostIdentityChanged(before hostIdentitySnapshot, st *client.Store, after client.Host) bool {
	if before.host.Name != after.Name ||
		before.host.SSH != after.SSH ||
		before.host.SSHConfig != after.SSHConfig ||
		!sameHostMachine(before.host.Machine, after.Machine) ||
		!sameHostProvider(before.host.Provider, after.Provider) {
		return true
	}
	nowHasPin := st.HasPin(after.Name)
	if before.hasPin != nowHasPin {
		return true
	}
	if !nowHasPin {
		return false
	}
	fps, err := st.PinnedFingerprints(after.Name)
	if before.pinReadErr != (err != nil) {
		return true
	}
	if err != nil {
		return false
	}
	return !slices.Equal(before.pinFPs, fps)
}

func sameHostMachine(a, b *client.Machine) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Provider == b.Provider &&
		a.ID == b.ID &&
		a.User == b.User &&
		a.Image == b.Image &&
		a.Template == b.Template
}

func sameHostProvider(a, b *client.Provider) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Script == b.Script
}

// secretPrompter returns a prompter bound to stdin/stderr for secret grant
// confirmation. Unlike prompts(cmd), it allows asking when stdout is
// redirected as long as stdin and stderr are terminals and input is not off.
func secretPrompter(cmd *cobra.Command) *prompter {
	p := prompts(cmd)
	p.on = secretTerminal(cmd)
	return p
}

// ensureSecretGrant enforces client.CheckSecretGrant for names on host h.
// When the refusal is solely because h is untrusted (no secret sets on_hosts)
// and stdin and stderr are a terminal with input on, it asks once whether to
// mark h trusted and runs the same pinned-key trust path as `host set <host>
// trusted=true` (isolation spec 14.8).
func ensureSecretGrant(ctx context.Context, cmd *cobra.Command, settings client.Settings, h *client.Host, names []string, conn *client.Conn) error {
	if len(names) == 0 {
		return nil
	}
	err := client.CheckSecretGrant(settings, *h, names)
	if err == nil {
		return nil
	}
	var ue *client.UntrustedSecretError
	if !errors.As(err, &ue) || !secretTerminal(cmd) {
		return err
	}
	st := client.StoreFromContext(ctx)
	before := snapshotHostIdentity(st, *h)
	p := secretPrompter(cmd)
	prompt := fmt.Sprintf(
		"%s is not marked trusted. It would hold %s in memory, and its root could read it. Mark %s trusted?",
		h.Name, strings.Join(ue.Secrets, ", "), h.Name,
	)
	ok, perr := p.yesNo(ctx, prompt, false)
	if perr != nil {
		return perr
	}
	if !ok {
		return err
	}
	if err := markHostTrustedAfterPrompt(ctx, cmd, h, before, conn); err != nil {
		return err
	}
	return client.CheckSecretGrant(settings, *h, names)
}

// markHostTrustedAfterPrompt persists trusted = true for h using the same lock,
// pinned-key check and compare-and-swap save path as `host set <host> trusted=true`.
func markHostTrustedAfterPrompt(ctx context.Context, cmd *cobra.Command, h *client.Host, before hostIdentitySnapshot, conn *client.Conn) error {
	st := client.StoreFromContext(ctx)
	unlock, err := st.LockHost(ctx, h.Name, "host set")
	if err != nil {
		return err
	}
	defer unlock()

	cur, err := st.FindHost(h.Name)
	if err != nil {
		return err
	}
	if hostIdentityChanged(before, st, cur) {
		return &client.UserError{
			Msg:  fmt.Sprintf("%s changed while waiting for trust confirmation; left it untrusted", cur.Name),
			Hint: fmt.Sprintf("Check %s with %s host show %s and try again.", cur.Name, brand.Name, client.ShellQuote(cur.Name)),
			Code: "host_changed",
		}
	}
	if !cur.Trusted {
		prev := cloneHost(cur)
		if err := verifyHostBeforeTrust(ctx, cur, true); err != nil {
			return err
		}
		cur.Trusted = true
		if err := st.SaveHostIfUnchanged(ctx, &prev, cur); err != nil {
			return err
		}
		say(cmd, "%s: trusted false → true.\n", cur.Name)
	}
	*h = cur
	if conn != nil {
		conn.Host = cur
	}
	return nil
}

// fetchExistingSessionSecrets resolves, enforces host trust for, fetches and
// validates secrets for an existing session during resume, fork or rewind.
func fetchExistingSessionSecrets(
	ctx context.Context,
	cmd *cobra.Command,
	h *client.Host,
	s client.Session,
	conn *client.Conn,
	passed []string,
	terminal bool,
) (map[string]api.Secret, error) {
	settings := client.StoreFromContext(ctx).LoadSettings()
	names, err := client.ResumeSecrets(*h, s, passed)
	if err != nil {
		var ue *client.UntrustedSecretError
		if errors.As(err, &ue) {
			if derr := client.CheckSecretsDefined(settings, ue.Secrets); derr != nil {
				return nil, derr
			}
			if terminal {
				if gerr := ensureSecretGrant(ctx, cmd, settings, h, ue.Secrets, conn); gerr != nil {
					return nil, gerr
				}
				names, err = client.ResumeSecrets(*h, s, passed)
			}
		}
		if err != nil {
			return nil, err
		}
	}
	// A password manager may want a touch, so the secrets get their own time.
	values, err := client.FetchSecrets(ctx, settings, names, terminal)
	if err != nil {
		return nil, err
	}
	for _, k := range s.SSHKeys {
		val, ok := values[k]
		if !ok {
			continue
		}
		if err := client.ValidateSSHKeyMaterial(k, val); err != nil {
			clear(values)
			return nil, err
		}
	}
	return values, nil
}

func printRotateSecrets(out io.Writer, hostName string, names []string) {
	if len(names) == 0 {
		return
	}
	fmt.Fprintf(out, "Rotate these secrets, which %s got: %s.\n", hostName, strings.Join(names, ", "))
}
