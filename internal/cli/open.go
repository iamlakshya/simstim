package cli

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/sshconfig"
)

// openEditorLauncher starts the chosen editor. Tests replace it so tests never
// launch a real GUI editor.
var openEditorLauncher = client.LaunchEditor

// openEditorLookPath finds an editor CLI on PATH. Tests replace it.
var openEditorLookPath = client.ResolveEditor

func openCmd() *cobra.Command {
	var editor string
	var yes bool
	cmd := &cobra.Command{
		Use:   "open [<host>/<session>|-]",
		Short: "Open a session in VS Code, Cursor or Zed",
		Long: "Opens a running session's workspace in VS Code, Cursor or Zed over SSH.\n" +
			"If SSH configuration for *." + brand.Name + " is missing, asks before setting it up.\n" +
			"Set [sessions] editor in config.toml to choose a default editor, or pass --editor.",
		Example: "  " + brand.Name + " open my-vps/auth-fix\n" +
			"  " + brand.Name + " open my-vps/auth-fix --editor cursor\n" +
			"  " + brand.Name + " open - --editor zed",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runOpen(cmd, args, editor, yes)
		},
	}
	cmd.Flags().StringVar(&editor, "editor", "", "editor to open: code, cursor or zed")
	addYes(cmd, &yes, "set up SSH configuration without asking")
	return cmd
}

func runOpen(cmd *cobra.Command, args []string, editorFlag string, yes bool) error {
	if _, err := client.ParseEditor(editorFlag); err != nil {
		return err
	}
	a, err := sessionArg(cmd, args, false)
	if err != nil {
		return err
	}
	settings := storeOf(cmd).LoadSettings()
	editorName, editorBin, err := openEditorLookPath(editorFlag, settings.Sessions.Editor, lookPath)
	if err != nil {
		return err
	}
	targetHost, targetSession, err := resolveOpenSession(cmd, a)
	if err != nil {
		return err
	}
	if _, err := client.EditorSSHHost(targetHost.Name, targetSession); err != nil {
		return err
	}
	if err := ensureOpenSSHConfig(cmd, targetHost.Name, targetSession.ID, yes); err != nil {
		return err
	}
	res, err := client.OpenSessionInEditor(cmd.Context(), targetHost, targetSession, client.OpenEditorOptions{
		Editor: editorName,
		LookPath: func(string) (string, error) {
			return editorBin, nil
		},
		Launch: openEditorLauncher,
	})
	if err != nil {
		return err
	}
	if res.Notice != "" {
		say(cmd, "%s\n", res.Notice)
	}
	say(cmd, "Opened %s on %s in %s.\n", shown(nameOf(targetSession)), shown(targetHost.Name), res.Editor)
	return nil
}

func resolveOpenSession(cmd *cobra.Command, a address) (client.Host, client.Session, error) {
	var host client.Host
	var sess client.Session
	err := a.open(cmd.Context(), cmd, func(_ context.Context, f found) error {
		if !f.conn.HasFeature(api.FeatureSFTP) || !f.conn.HasFeature(api.FeatureSSHExec) {
			return &client.UserError{
				Msg:  "the helper on " + f.host.Name + " is too old for open",
				Hint: brand.Name + " host upgrade " + f.host.Name,
				Code: "helper_old",
			}
		}
		target := *f.s
		sandbox := target
		if target.SandboxOf != "" {
			if primary := byID(f.list, target.SandboxOf); primary != nil {
				sandbox = *primary
			}
		}
		if err := checkSessionOpenable(f.host.Name, sandbox); err != nil {
			return err
		}
		host, sess = f.host, target
		return nil
	})
	return host, sess, err
}

// sandboxRunning reports whether s still has a live sandbox process or VM
// (including a microVM whose agent exited while the VM remained alive).
func sandboxRunning(s client.Session) bool {
	return s.Alive && s.State != api.StateStopped && s.State != api.StateLost
}

func checkSessionOpenable(hostName string, s client.Session) error {
	if sandboxRunning(s) {
		return nil
	}
	hint := fmt.Sprintf("%s resume %s", brand.Name, client.CommandTarget(hostName, s.ID))
	if api.IsWalled(s.Wall) {
		return &client.UserError{
			Msg:  fmt.Sprintf("sandbox %s on %s is stopped", shown(nameOf(s)), shown(hostName)),
			Hint: hint,
			Code: "sandbox_stopped",
		}
	}
	return &client.UserError{
		Msg:  fmt.Sprintf("session %s on %s is not running", shown(nameOf(s)), shown(hostName)),
		Hint: hint,
		Code: "session_stopped",
	}
}

func ensureOpenSSHConfig(cmd *cobra.Command, hostName, sessionID string, yes bool) error {
	home := storeOf(cmd).HomeDir()
	if home == "" {
		return &client.UserError{
			Msg:  "could not find your home folder",
			Hint: "Set HOME and run " + brand.Name + " ssh-config.",
			Code: "no_home",
		}
	}
	if sshconfig.IsConfigured(home) {
		return nil
	}
	if !yes {
		ok, perr := sessionPrompts(cmd, hostName, sessionID).confirm(
			cmd.Context(),
			qOpenSSHConfig,
			fmt.Sprintf("Set up SSH configuration for *.%s in ~/.ssh/config?", brand.Name),
			"a yes to set up SSH configuration",
		)
		if perr != nil {
			return perr
		}
		if !ok {
			return cancelled()
		}
	}
	if _, err := client.SetupSSHConfig(cmd.Context(), home, lookPath); err != nil {
		return err
	}
	say(cmd, "Set up SSH configuration for *.%s.\n", brand.Name)
	return nil
}
