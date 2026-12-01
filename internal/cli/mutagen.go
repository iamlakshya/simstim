package cli

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/mutagen"
)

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
			if err := mutagen.RunSSHWrap(cmd.Context(), cfgPath, args); err != nil {
				return silentError{code: mutagen.ExitCodeFromError(err)}
			}
			return nil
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
			if err := mutagen.RunSCPWrap(cmd.Context(), cfgPath, homesPath, args); err != nil {
				return silentError{code: mutagen.ExitCodeFromError(err)}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", "", "SSH config file for *."+brand.Name)
	cmd.Flags().StringVar(&homesPath, "homes", "", "JSON map of session targets to remote HOME paths")
	return cmd
}

func startLocalMutagenSync(ctx context.Context, cmd *cobra.Command, h client.Host, s client.Session, laptopDir string) (localSyncHandle, error) {
	stateDir := client.StoreFromContext(ctx).StateDir()
	errOut := ioFrom(ctx).ErrOut
	if cmd != nil {
		errOut = ioOf(cmd).ErrOut
	}
	mutagen.WarnOnce(stateDir, errOut)
	exePath, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("locate client executable for --sync: %w", err)
	}
	homeDir, _ := os.UserHomeDir()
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

// stopSessionSync stops any managed Mutagen sync for (hostName, sessionID).
// It is a fast no-op when the session was not started with --sync.
func stopSessionSync(ctx context.Context, hostName, sessionID string) {
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if err := mutagen.StopForSession(sctx, client.StoreFromContext(ctx).StateDir(), hostName, sessionID); err != nil {
		fmt.Fprintf(ioFrom(ctx).ErrOut, "Warning: could not stop live sync for %s/%s: %s\n",
			shownShort(hostName), shownShort(sessionID), client.CleanLine(err.Error()))
	}
}
