package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/mutagen"
)

var (
	runMutagenSSH = mutagen.RunSSHWrap
	runMutagenSCP = mutagen.RunSCPWrap
)

func mutagenWrapError(err error) error {
	if err == nil {
		return nil
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		return err
	}
	code := ee.ExitCode()
	if code < 0 {
		if ws, ok := ee.Sys().(interface {
			Signaled() bool
			Signal() syscall.Signal
		}); ok && ws.Signaled() {
			code = 128 + int(ws.Signal())
		} else {
			code = 1
		}
	}
	return silentError{code: code}
}

func mutagenSSHCmd() *cobra.Command {
	var cfgPath string
	cmd := &cobra.Command{
		Use:     "mutagen-ssh [-- <args>…]",
		Short:   "Internal SSH wrapper for Mutagen live sync",
		Long:    "Internal command run by Mutagen during live two-way sync to use the generated ssh-proxy config and run agent commands in $HOME.",
		Example: "  " + brand.Name + " mutagen-ssh --config ~/.ssh/" + brand.Name + "/config -- host uname -sm",
		Hidden:  true,
		Args:    cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return mutagenWrapError(runMutagenSSH(cmd.Context(), cfgPath, args))
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", "", "SSH config file for *."+brand.Name)
	return cmd
}

func mutagenSCPCmd() *cobra.Command {
	var cfgPath, homesPath string
	cmd := &cobra.Command{
		Use:     "mutagen-scp [-- <args>…]",
		Short:   "Internal SCP wrapper for Mutagen live sync",
		Long:    "Internal command run by Mutagen during live two-way sync to copy its agent into the session's $HOME over SFTP.",
		Example: "  " + brand.Name + " mutagen-scp --config cfg --homes homes.json -- file host:dst",
		Hidden:  true,
		Args:    cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return mutagenWrapError(runMutagenSCP(cmd.Context(), cfgPath, homesPath, args))
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", "", "SSH config file for *."+brand.Name)
	cmd.Flags().StringVar(&homesPath, "homes", "", "JSON map of session targets to remote HOME paths")
	return cmd
}

func startLocalMutagenSync(ctx context.Context, cmd *cobra.Command, h client.Host, s client.Session, laptopDir string) (localSyncHandle, error) {
	st := client.StoreFromContext(ctx)
	stateDir := st.StateDir()
	errOut := ioFrom(ctx).ErrOut
	if cmd != nil {
		errOut = ioOf(cmd).ErrOut
	}
	mutagen.WarnOnce(stateDir, errOut)
	exePath, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("locate client executable for --sync: %w", err)
	}
	homeDir := st.HomeDir()
	remoteWS := resolveSessionRemoteWorkspace(s)
	return mutagen.Start(ctx, mutagen.StartOptions{
		StateDir:        stateDir,
		HomeDir:         homeDir,
		ProxyBin:        proxyBinary(),
		ExePath:         exePath,
		HostName:        h.Name,
		SessionID:       s.ID,
		SessionName:     nameOf(s),
		LaptopDir:       laptopDir,
		RemoteWorkspace: remoteWS,
		RemoteHome:      resolveSessionRemoteHome(s),
		Ignore:          mutagenIgnoreLeftBehind(s),
		Stderr:          errOut,
	})
}

// mutagenIgnoreLeftBehind translates workspace-relative private paths skipped
// during mirroring into rooted Mutagen --ignore patterns relative to the synced
// directory so --sync does not immediately upload files left behind on the laptop.
func mutagenIgnoreLeftBehind(s client.Session) []string {
	if len(s.LeftOnLaptop) == 0 {
		return nil
	}
	sub := ""
	if s.Wall != nil && strings.HasPrefix(s.Wall.WorkspaceGuest, "/") && strings.HasPrefix(s.Cwd, s.Wall.WorkspaceGuest+"/") {
		sub = strings.TrimPrefix(s.Cwd, s.Wall.WorkspaceGuest+"/")
	}
	var out []string
	for _, rel := range s.LeftOnLaptop {
		p := strings.TrimPrefix(rel, "/")
		if sub != "" {
			trimmed, ok := strings.CutPrefix(p, sub+"/")
			if !ok {
				continue
			}
			p = trimmed
		}
		if p == "" {
			continue
		}
		out = append(out, "/"+escapeMutagenGlob(p))
	}
	return out
}

func escapeMutagenGlob(p string) string {
	var b strings.Builder
	b.Grow(len(p))
	for _, r := range p {
		switch r {
		case '*', '?', '[', ']', '\\':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func resolveSessionRemoteWorkspace(s client.Session) string {
	if strings.HasPrefix(s.Cwd, "/") {
		return s.Cwd
	}
	if s.Wall != nil && strings.HasPrefix(s.Wall.WorkspaceGuest, "/") {
		return s.Wall.WorkspaceGuest
	}
	return ""
}

func resolveSessionRemoteHome(s client.Session) string {
	if s.Wall != nil && strings.HasPrefix(s.Wall.GuestHome, "/") {
		return s.Wall.GuestHome
	}
	return ""
}
