package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

// secretPrompter returns a prompter bound to stdin/stderr for secret grant
// confirmation. Unlike prompts(cmd), it allows asking when stdout is
// redirected as long as stdin and stderr are terminals and input is not off.
func secretPrompter(cmd *cobra.Command) *prompter {
	p := prompts(cmd)
	p.on = secretTerminal(cmd)
	return p
}

// ensureSecretGrant delegates host-trust secret grant enforcement and prompt
// confirmation to Engine.EnsureSecretGrant (isolation spec 14.8).
func ensureSecretGrant(ctx context.Context, cmd *cobra.Command, settings client.Settings, h *client.Host, names []string, conn *client.Conn) error {
	var eng *engine.Engine
	if appAttached(ctx) {
		eng = appFromContext(ctx).engine
	} else {
		eng = engine.New(engine.Deps{Store: client.StoreFromContext(ctx)})
	}
	var sc engine.SessionConn
	if conn != nil {
		sc = conn
	}
	return eng.EnsureSecretGrant(ctx, settings, h, names, sc, secretTerminal(cmd), sessionObserver(cmd))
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
	st := client.StoreFromContext(ctx)
	settings, err := st.LoadSettingsStrict()
	if err != nil {
		return nil, err
	}
	names, err := st.ResumeSecrets(*h, s, passed)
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
				names, err = st.ResumeSecrets(*h, s, passed)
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
