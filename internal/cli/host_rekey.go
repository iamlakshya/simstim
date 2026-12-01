package cli

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

func hostRekeyCmd() *cobra.Command {
	var hostKey, confirm string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "rekey <host>",
		Short: "Replace a host's pinned SSH host key",
		Long: "Reads the host's current SSH public key without logging in, shows the old and new\n" +
			"fingerprints, and replaces the pinned key after you type the host's name. If the host\n" +
			"was marked trusted, rekeying resets it to untrusted until you mark it trusted again.\n\n" +
			"Use this only when you know why the key changed, for example after reinstalling the host.\n" +
			"Without a terminal, pass --confirm <host> (and --host-key SHA256:… to check the new key).",
		Example: "  " + brand.Name + " host rekey my-vps\n" +
			"  " + brand.Name + " host rekey my-vps --host-key SHA256:… --confirm my-vps",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			res, err := rekeyHostResult(cmd.Context(), prompts(cmd), args[0], hostKey, confirm)
			if err != nil {
				return err
			}
			if asJSON {
				return printJSONCmd(cmd, res)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&hostKey, "host-key", "", "require the new host key to match this SHA256 fingerprint (SHA256:…)")
	addConfirm(cmd, &confirm, "type the host's name here instead of at the prompt")
	addJSON(cmd, &asJSON)
	return cmd
}

func rekeyHost(ctx context.Context, p *prompter, name, hostKey, confirm string) error {
	_, err := rekeyHostResult(ctx, p, name, hostKey, confirm)
	return err
}

func rekeyHostResult(ctx context.Context, p *prompter, name, hostKey, confirm string) (schema.HostRekeyResult, error) {
	st := client.StoreFromContext(ctx)
	h, err := st.FindHost(name)
	if err != nil {
		return schema.HostRekeyResult{}, err
	}
	if h.SSH == "" {
		return schema.HostRekeyResult{}, &client.UserError{
			Msg:  fmt.Sprintf("%s is reached through %s, so it has no SSH host key", h.Name, h.Target()),
			Hint: "Only hosts reached over SSH have a pinned host key.",
			Code: "needs_ssh",
		}
	}
	if confirm != "" && confirm != h.Name {
		return schema.HostRekeyResult{}, &client.UserError{
			Msg:  fmt.Sprintf("--confirm %q does not match the host name %q", confirm, h.Name),
			Hint: fmt.Sprintf("%s host rekey %s --confirm %s", brand.Name, h.Name, h.Name),
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	oldHasPin := st.HasPin(h.Name)
	oldFPs, oldErr := st.PinnedFingerprints(h.Name)
	before := hostIdentitySnapshot{
		host:       cloneHost(h),
		hasPin:     oldHasPin,
		pinFPs:     validFingerprints(oldFPs, oldErr),
		pinReadErr: oldHasPin && oldErr != nil,
	}
	fctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	keys, newFPs, err := client.FetchRekeyKeys(fctx, h, hostKey)
	cancel()
	if err != nil {
		return schema.HostRekeyResult{}, err
	}
	switch {
	case oldErr == nil && len(oldFPs) > 0:
		fmt.Fprintf(p.out, "Old host key: %s\n", strings.Join(oldFPs, ", "))
	case !oldHasPin:
		fmt.Fprintf(p.out, "Old host key: none\n")
	default:
		fmt.Fprintf(p.out, "Old host key: unreadable (%v)\n", oldErr)
	}
	fmt.Fprintf(p.out, "New host key: %s\n", strings.Join(newFPs, ", "))

	if confirm == "" {
		if !p.on {
			return schema.HostRekeyResult{}, p.needs(qHostRekey, "the typed host name to replace the pinned host key of "+h.Name, "--confirm", h.Name)
		}
		ok, err := p.typedName(ctx, fmt.Sprintf("Type %s to replace its pinned host key, or press Enter to keep it:", h.Name), h.Name)
		if err != nil {
			return schema.HostRekeyResult{}, err
		}
		if !ok {
			fmt.Fprintf(p.out, "Kept the pinned host key of %s.\n", h.Name)
			return schema.HostRekeyResult{
				V:               schema.Version,
				Host:            h.Name,
				Replaced:        false,
				OldFingerprints: validFingerprints(oldFPs, oldErr),
				NewFingerprints: slices.Clone(newFPs),
				Trusted:         h.Trusted,
			}, nil
		}
		if stopped(ctx) {
			return schema.HostRekeyResult{}, errInterrupted
		}
	}
	unlock, err := st.LockHost(ctx, h.Name, "host rekey")
	if err != nil {
		return schema.HostRekeyResult{}, err
	}
	defer unlock()
	h, err = st.FindHost(h.Name)
	if err != nil {
		return schema.HostRekeyResult{}, err
	}
	if hostIdentityChanged(before, st, h) {
		q := client.ShellQuote(h.Name)
		return schema.HostRekeyResult{}, &client.UserError{
			Msg:  fmt.Sprintf("%s changed while waiting to confirm its new host key; kept its current pin", h.Name),
			Hint: fmt.Sprintf("Inspect %s with %s host show %s and run %s host rekey %s again.", h.Name, brand.Name, q, brand.Name, q),
			Code: "host_changed",
		}
	}
	wasTrusted := h.Trusted
	fps, err := client.ApplyRekey(ctx, h, keys)
	if err != nil {
		return schema.HostRekeyResult{}, err
	}
	if wasTrusted {
		fmt.Fprintf(p.out, "Replaced the pinned host key of %s: %s. Marked %s untrusted (run `%s host set %s trusted=true` once you are sure).\n",
			h.Name, fps[0], h.Name, brand.Name, client.ShellQuote(h.Name))
	} else {
		fmt.Fprintf(p.out, "Replaced the pinned host key of %s: %s.\n", h.Name, fps[0])
	}
	return schema.HostRekeyResult{
		V:               schema.Version,
		Host:            h.Name,
		Replaced:        true,
		OldFingerprints: validFingerprints(oldFPs, oldErr),
		NewFingerprints: nonNilStrings(fps),
		Trusted:         false,
		ResetTrusted:    wasTrusted,
	}, nil
}

func validFingerprints(fps []string, err error) []string {
	if err != nil || len(fps) == 0 {
		return nil
	}
	return slices.Clone(fps)
}
