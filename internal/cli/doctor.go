package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/keyread"
	"github.com/iamlakshya/simstim/internal/keys"
	"github.com/iamlakshya/simstim/internal/schema"
)

func doctorCmd() *cobra.Command {
	var fix, yes, asJSON bool
	var format, hostName string
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check this machine and its terminal",
		Long: "Checks this computer: ssh, the config files and the secrets' commands. With --fix it\n" +
			"offers to fix what it can: SSH configs it generated for hosts you removed, and\n" +
			"ControlMaster sockets whose master died. Each fix is shown before it runs.\n" +
			"With --format markdown it prints one redacted Markdown block ready to paste into a\n" +
			"bug report (add --host <host> to include that host's doctor report). Nothing is uploaded.\n" +
			"`host doctor <host>` checks a host.",
		Example: "  " + brand.Name + " doctor\n" +
			"  " + brand.Name + " doctor --fix\n" +
			"  " + brand.Name + " doctor --json\n" +
			"  " + brand.Name + " doctor --format markdown\n" +
			"  " + brand.Name + " doctor --format markdown --host my-vps",
		Args: unknownCommand,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := validateDoctorFormat(format, asJSON, fix, hostName); err != nil {
				return err
			}
			if format == doctorFormatMarkdown {
				return runDoctorMarkdown(cmd, hostName)
			}
			if asJSON && fix && !yes {
				// With --json nothing is asked, so -y must answer for each fix.
				return prompts(cmd).needs(qFix, "a yes for each fix")
			}
			st := storeOf(cmd)
			checks, fixes := st.LocalChecks(), st.LocalFixes(false, nil)
			if asJSON && fix {
				res, err := applyAll(fixes, func(ids []string) ([]client.Fix, error) {
					return applyLocal(cmd.Context(), ids)
				})
				if err != nil {
					return err
				}
				fixes = res
			}
			if asJSON {
				return printJSONCmd(cmd, schema.DoctorResult{
					V:      schema.Version,
					Checks: mapChecks(checks),
					Fixes:  mapFixes(fixes),
				})
			}
			ios := ioOf(cmd)
			out := &errWriter{w: ios.Out}
			fmt.Fprintln(out, "This computer:")
			printChecks(out, ios.ErrOut, checks)
			if !fix {
				for _, f := range fixes {
					fmt.Fprintf(out, "  ✕ %s\n", f.Problem)
				}
				if out.err != nil {
					return out.err
				}
				if len(fixes) > 0 {
					say(cmd, "\nTry: %s doctor --fix\n", brand.Name)
				}
				return nil
			}
			if out.err != nil {
				return out.err
			}
			return offerFixes(cmd.Context(), prompts(cmd), qFix, fixes, yes, func(ids []string) ([]client.Fix, error) {
				return applyLocal(cmd.Context(), ids)
			})
		},
	}
	addJSON(cmd, &asJSON)
	addFix(cmd, &fix, "offer to fix the problems found, one by one")
	addYes(cmd, &yes, "with --fix, apply every fix without asking")
	cmd.Flags().StringVar(&format, "format", doctorFormatText, "output format: text or markdown (redacted block ready to paste into a bug report)")
	addHostFlag(cmd, &hostName, "include this host's doctor report (with --format markdown)")
	var termJSON bool
	termCmd := &cobra.Command{
		Use:     "terminal",
		Short:   "Ask this terminal what it supports: keys, colours and more",
		Example: "  " + brand.Name + " doctor terminal\n  " + brand.Name + " doctor terminal --json",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runTerminalProbe(cmd.Context(), ioOf(cmd), termJSON)
		},
	}
	addJSON(termCmd, &termJSON)
	cmd.AddCommand(termCmd)

	var keysJSON bool
	keysCmd := &cobra.Command{
		Use:   "keys",
		Short: "Show each key as the terminal sends it, and the client's own keys",
		Long: "Turns on the kitty keyboard protocol, then prints each key press as bytes.\n" +
			"To check the path to a host, start a session that runs the same tester there:\n" +
			"  " + brand.Name + " new <host> -- " + brand.HostBinary + " keytest",
		Example: "  " + brand.Name + " doctor keys\n  " + brand.Name + " doctor keys --json",
		Args:    cobra.NoArgs,
		RunE:    func(cmd *cobra.Command, _ []string) error { return runKeyTester(cmd.Context(), ioOf(cmd), keysJSON) },
	}
	addJSON(keysCmd, &keysJSON)
	cmd.AddCommand(keysCmd)
	return cmd
}

// keyTester prints each key as the terminal sends it, until q twice, or
// until ctx ends: a signal ends its wait for a key, whether or not the read
// can be cancelled, and its defers put the terminal back.
func keyTester(ctx context.Context) error {
	return runKeyTester(ctx, ioFrom(ctx), false)
}

func runKeyTester(ctx context.Context, ios *IOStreams, asJSON bool) error {
	ios = ios.normalized()
	inFile := ios.InFile()
	if inFile == nil {
		return &client.UserError{Msg: "the key tester needs a terminal", Hint: "Run it from a terminal.", Code: "no_terminal", Kind: client.KindUsage}
	}
	ctrlW := ios.Out
	if asJSON {
		w, closeCtrl, err := openTTYControl(inFile)
		if err != nil {
			return &client.UserError{Msg: "the key tester needs a terminal", Hint: "Run it from a terminal.", Code: "no_terminal", Kind: client.KindUsage}
		}
		defer closeCtrl()
		ctrlW = w
	} else if !ios.IsInTTY() {
		return &client.UserError{Msg: "the key tester needs a terminal", Hint: "Run it from a terminal.", Code: "no_terminal", Kind: client.KindUsage}
	}
	fd := int(inFile.Fd())
	s := client.StoreFromContext(ctx).LoadSettings()
	dk, err := keys.Parse(s.Attach.DetachKey)
	if err != nil {
		return &client.UserError{Msg: "bad detach key: " + err.Error(), Hint: "Fix attach.detach_key in the config.", Code: "bad_config", Kind: client.KindUsage}
	}
	pk, err := keys.Parse(s.Attach.ImagePasteKey)
	if err != nil {
		return &client.UserError{Msg: "bad image paste key: " + err.Error(), Hint: "Fix attach.image_paste_key in the config.", Code: "bad_config", Kind: client.KindUsage}
	}
	if err := keyread.CheckStuck(inFile); err != nil {
		return terminalReadError(err)
	}
	original, err := term.GetState(fd)
	if err != nil {
		return fmt.Errorf("read the terminal state: %w", err)
	}
	// A Windows reader can change console modes in its factory. Restore the
	// state from before that factory, after the reader's own cleanup.
	defer func() { _ = term.Restore(fd, original) }()
	stopSIGPIPE := ignoreSIGPIPE()
	defer stopSIGPIPE()
	in, done, err := inputOf(inFile)
	if err != nil {
		return err
	}
	if _, err := term.MakeRaw(fd); err != nil {
		done()
		return fmt.Errorf("put the terminal in raw mode: %w", err)
	}
	// Kitty keyboard flags 1|2|4|8|16: report everything, with event types.
	cleanupTTY, err := enableKeyTesterTTY(ctrlW)
	if err != nil {
		done()
		return fmt.Errorf("enable key tester terminal modes: %w", err)
	}
	defer cleanupTTY()
	defer done()
	if !asJSON {
		fmt.Fprintf(ios.Out, "Press keys. %s owns %s (detach) and %s (image paste). Press q twice to quit.\r\n\r\n", brand.DisplayName, dk, pk)
	}
	sctx, cancel := stopping(ctx)
	defer cancel()
	f := keys.New(dk, pk)
	qs := 0
	var writeErr error
	err = keys.ReadUntil(sctx, in, func(b []byte) bool {
		for _, p := range f.Feed(b) {
			if err := emitKeyPiece(ios.Out, p, asJSON); err != nil {
				writeErr = err
				return false
			}
			if isKeyTesterQuit(p, &qs) {
				return false
			}
		}
		return true
	})
	if writeErr != nil {
		return writeErr
	}
	if err != nil {
		return fmt.Errorf("read the keys: %w", err)
	}
	return nil
}

func enableKeyTesterTTY(w io.Writer) (func(), error) {
	if _, err := io.WriteString(w, "\x1b[>31u\x1b[?2004h"); err != nil {
		return nil, fmt.Errorf("write key tester mode sequence: %w", err)
	}
	return func() { _, _ = io.WriteString(w, "\x1b[<u\x1b[?2004l") }, nil
}

func isKeyTesterQuit(p keys.Piece, qs *int) bool {
	if string(p.Raw) == "q" || string(p.Raw) == "\x1b[113u" {
		*qs++
		return *qs >= 2
	}
	if p.Kind != keys.Match || !p.Release {
		*qs = 0
	}
	return false
}

func emitKeyPiece(w io.Writer, p keys.Piece, asJSON bool) error {
	if asJSON {
		line, err := json.Marshal(mapDoctorKeyEvent(p))
		if err != nil {
			return fmt.Errorf("encode key event JSON: %w", err)
		}
		if _, err := fmt.Fprintf(w, "%s\n", jsonSafe(line)); err != nil {
			return fmt.Errorf("write key event JSON: %w", err)
		}
		return nil
	}
	label := ""
	switch p.Kind {
	case keys.Match:
		label = []string{"  ← detach key", "  ← image paste key"}[p.Index]
		if p.Release {
			label += " (release)"
		}
	case keys.Paste:
		label = "  ← a paste"
	case keys.Pass:
		// Bytes that pass through get no label.
	}
	_, _ = fmt.Fprintf(w, "%s%s\r\n", strconv.Quote(string(p.Raw)), label)
	return nil
}
