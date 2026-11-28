package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/client"
)

// secretPrompter returns a prompter bound to stdin/stderr for secret grant
// confirmation. Unlike prompts(cmd), it allows asking when stdout is
// redirected as long as stdin and stderr are terminals and input is not off.
func secretPrompter(ctx context.Context, cmd *cobra.Command) *prompter {
	p := prompts(cmd)
	p.ctx = ctx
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
	p := secretPrompter(ctx, cmd)
	prompt := fmt.Sprintf(
		"%s is not marked trusted. It would hold %s in memory, and its root could read it. Mark %s trusted?",
		h.Name, strings.Join(ue.Secrets, ", "), h.Name,
	)
	ok, perr := p.yesNo(prompt, false)
	if perr != nil {
		return perr
	}
	if !ok {
		return err
	}
	if err := markHostTrustedAfterPrompt(ctx, cmd, h, conn); err != nil {
		return err
	}
	return client.CheckSecretGrant(settings, *h, names)
}

// markHostTrustedAfterPrompt persists trusted = true for h using the same lock,
// pinned-key check and compare-and-swap save path as `host set <host> trusted=true`.
func markHostTrustedAfterPrompt(ctx context.Context, cmd *cobra.Command, h *client.Host, conn *client.Conn) error {
	unlock, err := client.LockHost(ctx, h.Name, "host set")
	if err != nil {
		return err
	}
	defer unlock()

	cur, err := client.FindHost(h.Name)
	if err != nil {
		return err
	}
	if !cur.Trusted {
		prev := cloneHost(cur)
		if err := verifyHostBeforeTrust(ctx, cur, true); err != nil {
			return err
		}
		cur.Trusted = true
		if err := client.SaveHostIfUnchanged(ctx, &prev, cur); err != nil {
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

// rotateSecretsForRm collects secret names host h may have received from
// config, cached session records and any live sessions inspected before removal.
func rotateSecretsForRm(h client.Host, liveSessions []client.Session) []string {
	settings := client.LoadSettings()
	cached := client.LoadSessionCache().Sessions[h.Name]
	all := make([]client.Session, 0, len(cached)+len(liveSessions))
	all = append(all, cached...)
	all = append(all, liveSessions...)
	return client.RotateSecretsForHost(settings, h, all)
}

func printRotateSecrets(out io.Writer, hostName string, names []string) {
	if len(names) == 0 {
		return
	}
	fmt.Fprintf(out, "Rotate these secrets, which %s got: %s.\n", hostName, strings.Join(names, ", "))
}
