package cli

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/sshconfig"
	"github.com/iamlakshya/simstim/internal/client/sshserve"
)

func sshConfigCmd() *cobra.Command {
	var remove, yes, asJSON bool
	cmd := &cobra.Command{
		Use:   "ssh-config",
		Short: "Set up SSH for editors, scp, sftp and rsync into sessions",
		Long: "Writes ~/.ssh/" + brand.Name + "/config and ~/.ssh/" + brand.Name + "/known_hosts so that VS Code, Cursor, Zed, scp,\n" +
			"sftp, rsync and plain ssh can connect to <session>.<host>." + brand.Name + " through this client.\n" +
			"SSH ends in this client, so no SSH daemon runs in the session.",
		Example: "  " + brand.Name + " ssh-config\n" +
			"  " + brand.Name + " ssh-config --yes --json\n" +
			"  " + brand.Name + " ssh-config --remove",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runSSHConfig(cmd, remove, yes, asJSON)
		},
	}
	cmd.Flags().BoolVar(&remove, "remove", false, "remove the generated SSH files and the Include line")
	addYes(cmd, &yes, "add the Include line to ~/.ssh/config without asking")
	addJSON(cmd, &asJSON)
	return cmd
}

func runSSHConfig(cmd *cobra.Command, remove, yes, asJSON bool) error {
	home := storeOf(cmd).HomeDir()
	if home == "" {
		return &client.UserError{
			Msg:  "could not find your home folder",
			Hint: "Set HOME and run ssh-config again.",
			Code: "no_home",
		}
	}
	if remove {
		return removeSSHConfig(cmd, home, asJSON)
	}
	if err := checkLocalOpenSSH(cmd.Context()); err != nil {
		return err
	}
	key, err := sshconfig.EnsureHostKey(storeOf(cmd).StateDir())
	if err != nil {
		return err
	}
	cfgPath, khPath, err := sshconfig.WriteFiles(home, key, proxyBinary())
	if err != nil {
		if errors.Is(err, sshconfig.ErrInvalidProxyCmd) {
			return &client.UserError{
				Msg:  "invalid client executable path for ProxyCommand",
				Hint: "Move the executable to a path without control characters and run " + brand.Name + " ssh-config again.",
				Code: "bad_proxy_cmd",
			}
		}
		return err
	}
	say(cmd, "Wrote %s and %s.\n", client.CleanPath(cfgPath), client.CleanPath(khPath))
	say(cmd, "%s\n", sshconfig.TrustNotice)
	added, present, err := maybeAddSSHInclude(cmd, home, cfgPath, yes)
	if err != nil {
		return err
	}
	if asJSON {
		_, _, _, userCfg := sshconfig.ConfigPaths(home)
		return printJSONCmd(cmd, mapSSHConfigWritten(cfgPath, khPath, userCfg, sshconfig.IncludeLine(), added, present))
	}
	return nil
}

func removeSSHConfig(cmd *cobra.Command, home string, asJSON bool) error {
	remInc, remDir, err := sshconfig.Remove(home)
	if err != nil {
		return err
	}
	if asJSON {
		_, cfgPath, khPath, userCfg := sshconfig.ConfigPaths(home)
		return printJSONCmd(cmd, mapSSHConfigRemoved(cfgPath, khPath, userCfg, sshconfig.IncludeLine(), remInc, remDir))
	}
	if !remInc && !remDir {
		say(cmd, "Nothing to remove.\n")
		return nil
	}
	say(cmd, "Removed SSH configuration for *.%s.\n", brand.Name)
	return nil
}

func checkLocalOpenSSH(ctx context.Context) error {
	return client.CheckLocalOpenSSH(ctx)
}

func maybeAddSSHInclude(cmd *cobra.Command, home, cfgPath string, yes bool) (added, present bool, err error) {
	addInclude := yes
	if !yes {
		p := prompts(cmd)
		ok, perr := p.confirm(cmd.Context(), qSSHConfig, fmt.Sprintf("Add %q to the top of ~/.ssh/config?", sshconfig.IncludeLine()), "a yes to edit ~/.ssh/config")
		if perr != nil {
			return false, false, perr
		}
		addInclude = ok
	}
	if !addInclude {
		present = sshconfig.IsConfigured(home)
		if !present {
			note(cmd, "ssh_include_skipped", fmt.Sprintf("Left ~/.ssh/config unchanged. Add %q at its top, or run %s ssh-config --yes.", sshconfig.IncludeLine(), brand.Name))
		}
		return false, present, nil
	}
	changed, err := sshconfig.EnsureInclude(home)
	if err != nil {
		return false, false, err
	}
	if changed {
		say(cmd, "Added %s to ~/.ssh/config.\n", sshconfig.IncludeLine())
	} else {
		say(cmd, "~/.ssh/config already includes %s.\n", client.CleanPath(cfgPath))
	}
	return changed, true, nil
}

// proxyBinary is the raw client binary name or path that ProxyCommand runs:
// brand.Name when the copy on PATH is this very executable, so the line
// survives upgrades in place, and this executable's unquoted path otherwise.
// An older or other copy earlier on PATH would serve the proxy with the wrong
// version.
func proxyBinary() string {
	return client.ProxyBinary(lookPath)
}

// lookPath finds a command on PATH. Tests replace it.
var lookPath = exec.LookPath

func sshProxyCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "ssh-proxy <target>",
		Short:   "Serve SSH on stdin and stdout for OpenSSH ProxyCommand",
		Long:    "Internal command run by OpenSSH ProxyCommand for <session>.<host>." + brand.Name + ".",
		Example: "  " + brand.Name + " ssh-proxy auth-fix.my-vps." + brand.Name,
		Hidden:  true,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runSSHProxy(cmd, args[0])
		},
	}
}

func runSSHProxy(cmd *cobra.Command, target string) error {
	backend, cleanup, err := openSSHProxyBackend(cmd, target)
	if err != nil {
		return err
	}
	defer cleanup()
	key, err := sshconfig.EnsureHostKey(storeOf(cmd).StateDir())
	if err != nil {
		return err
	}
	ios := ioOf(cmd)
	return sshserve.ServeStdio(cmd.Context(), ios.In, ios.Out, key, backend)
}

func openSSHProxyBackend(cmd *cobra.Command, target string) (backend *client.SessionSSHBackend, cleanup func(), err error) {
	sessRef, hostName, err := sshconfig.ParseTarget(target)
	if err != nil {
		return nil, nil, &client.UserError{
			Msg:  err.Error(),
			Hint: fmt.Sprintf("Use <session>.<host>.%s, such as auth-fix.my-vps.%s.", brand.Name, brand.Name),
			Code: "bad_address",
			Kind: client.KindUsage,
		}
	}
	h, err := storeOf(cmd).FindHost(hostName)
	if err != nil {
		return nil, nil, err
	}
	s, hasSSHOpen, err := resolveAndWakeSSHProxy(cmd, h, sessRef)
	if err != nil {
		return nil, nil, err
	}
	tctx, tcancel := context.WithTimeout(cmd.Context(), 30*time.Second)
	tr, err := client.HostTransport(tctx, h, false)
	tcancel()
	if err != nil {
		return nil, nil, err
	}
	cleanup = func() {}
	walled := api.IsWalled(s.Wall)
	if walled && hasSSHOpen {
		pctx, pcancel := context.WithTimeout(cmd.Context(), 10*time.Second)
		presence, perr := client.OpenSSHPresence(pctx, tr, h, s.ID)
		pcancel()
		if perr != nil {
			return nil, nil, perr
		}
		cleanup = func() { _ = presence.Close() }
	}
	backend = &client.SessionSSHBackend{
		Host:      h,
		SessionID: s.ID,
		Transport: tr,
		Walled:    walled,
	}
	return backend, cleanup, nil
}

func resolveAndWakeSSHProxy(cmd *cobra.Command, h client.Host, sessRef string) (s *client.Session, hasSSHOpen bool, err error) {
	cctx, cancel := context.WithTimeout(cmd.Context(), 60*time.Second)
	defer cancel()
	conn, err := client.Dial(cctx, h, false)
	if err != nil {
		return nil, false, err
	}
	defer conn.Close()
	list, err := listSessions(cctx, conn)
	if err != nil {
		return nil, false, err
	}
	s, err = findIn(cmd, list, sessRef, h.Name)
	if err != nil {
		return nil, false, rewriteSSHProxyFindError(err, h.Name, list, sessRef)
	}
	if !conn.HasFeature(api.FeatureSFTP) || !conn.HasFeature(api.FeatureSSHExec) {
		return nil, false, &client.UserError{
			Msg:  "the helper on " + h.Name + " is too old for ssh-proxy",
			Hint: brand.Name + " host upgrade " + client.ShellQuote(h.Name),
			Code: "helper_old",
		}
	}
	hasSSHOpen = conn.HasFeature(api.FeatureSSHOpen)
	if s.State == api.StateStopped {
		s, err = wakeForSSHProxy(cmd, h, conn, s)
		if err != nil {
			return nil, false, err
		}
	} else if api.IsWalled(s.Wall) && !s.Alive && client.Ended(*s) {
		return nil, false, endedError(h, *s)
	}
	return s, hasSSHOpen, nil
}

func rewriteSSHProxyFindError(err error, hostName string, list []client.Session, ref string) error {
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "session_ambiguous" {
		return err
	}
	cp := *ue
	cp.Hint = lsOf(hostName)
	_, byName, _ := api.MatchSession(list, ref)
	if len(byName) > 0 && api.ValidSessionID(byName[0].ID) && client.ValidHostName(hostName) {
		cp.Hint = fmt.Sprintf("Use %s.%s.%s (or run %s)", byName[0].ID, hostName, brand.Name, lsOf(hostName))
	}
	return &cp
}

// wakeForSSHProxy wakes a stopped session without touching stdin or stdout
// (which belong to the OpenSSH ProxyCommand stream, spec 17.7).
func wakeForSSHProxy(cmd *cobra.Command, h client.Host, conn *client.Conn, s *client.Session) (*client.Session, error) {
	if !conn.HasFeature("resume") {
		return nil, endedError(h, *s)
	}
	wctx, wcancel := context.WithTimeout(cmd.Context(), 2*time.Minute)
	defer wcancel()
	res, now, err := resumeRacing(wctx, cmd, found{host: h, conn: conn, s: s}, client.ResumeArgs{}, nil, false)
	if err != nil {
		return nil, err
	}
	if now != nil {
		return now, nil
	}
	return &res.Session, nil
}
