package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pkg/sftp"
	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/review"
)

var (
	cpOpenTimeout     = 60 * time.Second
	cpTransferTimeout = 10 * time.Minute
)

func cpCmd() *cobra.Command {
	var force, allowFlagged, recursive, asJSON bool
	cmd := &cobra.Command{
		Use:   "cp <source> <destination>",
		Short: "Copy files or folders into or out of a session over SFTP",
		Long: "Copies a file or folder between this machine and a session's workspace over SFTP.\n" +
			"Name the remote side as <host>/<session>:<path>. A relative path starts in the session's workspace;\n" +
			"inside a sandbox, ~/ expands to the sandbox's home (/home/agent/, or your laptop's home path in a\n" +
			"mirrored session) and cp reaches /work, that home, /tmp, /mnt and the session's workspace.\n" +
			"sandbox.cp_max in config.toml caps each copy (256 MiB by default). Writes on this machine stay\n" +
			"inside os.Root without following symbolic links, and files that can run code are flagged for review.",
		Example: "  " + brand.Name + " cp my-vps/auth-fix:notes.md .\n" +
			"  " + brand.Name + " cp my-vps/auth-fix:~/notes.md .\n" +
			"  " + brand.Name + " cp ./data.csv my-vps/auth-fix:data.csv\n" +
			"  " + brand.Name + " cp my-vps/auth-fix:notes.md . --json",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return executeCP(cmd, args, force, allowFlagged, asJSON)
		},
	}
	addForceShort(cmd, &force, "replace existing files at the destination")
	cmd.Flags().BoolVarP(&recursive, "recursive", "r", false, "copy folders recursively (already the default)")
	cmd.Flags().BoolVar(&allowFlagged, "allow-flagged", false, "copy files that can run code or contain hidden text without asking")
	addJSON(cmd, &asJSON)
	return cmd
}

func executeCP(cmd *cobra.Command, args []string, force, allowFlagged, asJSON bool) error {
	srcHost, srcSess, srcPath, srcRemote := parseCPSpec(args[0])
	dstHost, dstSess, dstPath, dstRemote := parseCPSpec(args[1])
	if srcRemote == dstRemote {
		return &client.UserError{
			Msg:  "one side of cp must be <host>/<session>:<path> and the other a local path",
			Hint: brand.Name + " cp my-vps/auth-fix:notes.md .",
			Code: "bad_address",
			Kind: client.KindUsage,
		}
	}
	settings := loadSettingsFor(cmd)
	maxBytes, _, err := client.CheckCPMax(settings.Sandbox.CPMax)
	if err != nil {
		return err
	}
	p := prompts(cmd)
	opt := client.CopyOptions{
		Force:        force,
		AllowFlagged: allowFlagged,
		MaxBytes:     maxBytes,
		ConfirmFlagged: func(res review.Result) (bool, error) {
			if !p.on {
				return false, nil
			}
			errPrintf(cmd, "Flagged files: %s\n", client.CleanLine(res.Summary()))
			return p.yesNo(cmd.Context(), "Copy the listed files that can run code or contain hidden text?", false)
		},
	}
	if srcRemote {
		return runCPDirection(cmd, settings, srcHost+"/"+srcSess, "from_session", args[0], args[1], srcPath, opt, asJSON)
	}
	return runCPDirection(cmd, settings, dstHost+"/"+dstSess, "to_session", args[0], args[1], dstPath, opt, asJSON)
}

type sftpSessionOpener func(context.Context, client.Host, *client.Session) (*sftp.Client, io.Closer, error)

func runCPDirection(cmd *cobra.Command, settings client.Settings, target, direction, srcArg, dstArg, remotePath string, opt client.CopyOptions, asJSON bool) error {
	return runCPDirectionWith(cmd, settings, target, direction, srcArg, dstArg, remotePath, opt, asJSON, client.OpenSessionSFTP)
}

type cpTransferGuard struct {
	timeout  time.Duration
	onExpire func()
	mu       sync.Mutex
	timer    *time.Timer
	expired  atomic.Bool
}

func newCPTransferGuard(timeout time.Duration, onExpire func()) *cpTransferGuard {
	g := &cpTransferGuard{timeout: timeout, onExpire: onExpire}
	g.arm()
	return g
}

func (g *cpTransferGuard) arm() {
	if g.timeout <= 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.timer != nil {
		g.timer.Stop()
	}
	g.timer = time.AfterFunc(g.timeout, func() {
		g.expired.Store(true)
		g.onExpire()
	})
}

func (g *cpTransferGuard) stop() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.timer != nil {
		g.timer.Stop()
	}
}

func (g *cpTransferGuard) timedOut() bool {
	return g.expired.Load()
}

func runCPDirectionWith(
	cmd *cobra.Command,
	settings client.Settings,
	target, direction, srcArg, dstArg, remotePath string,
	opt client.CopyOptions,
	asJSON bool,
	openSFTP sftpSessionOpener,
) error {
	h, s, err := resolveCPSession(cmd, target)
	if err != nil {
		return err
	}
	if opt.MaxBytes, err = cpMaxFor(settings, h, opt.MaxBytes); err != nil {
		return err
	}
	ctx := cmd.Context()
	openTimeout := cpOpenTimeout
	openCtx, openCancel := context.WithTimeout(ctx, openTimeout)
	sc, closer, err := openSFTP(openCtx, h, s)
	openCancel()
	if err != nil {
		if ctx.Err() == nil && errors.Is(openCtx.Err(), context.DeadlineExceeded) {
			var ue *client.UserError
			if !errors.As(err, &ue) {
				return &client.UserError{
					Msg:  fmt.Sprintf("opening SFTP to %s timed out after %s", h.Name, openTimeout),
					Hint: brand.Name + " host doctor " + client.ShellQuote(h.Name),
					Code: "cp_timeout",
					Kind: client.KindTimeout,
				}
			}
		}
		return err
	}
	var closeOnce sync.Once
	closeSFTP := func() {
		closeOnce.Do(func() { _ = closer.Close() })
	}
	stopCancel := context.AfterFunc(ctx, closeSFTP)
	transferTimeout := cpTransferTimeout
	guard := newCPTransferGuard(transferTimeout, closeSFTP)
	defer func() {
		guard.stop()
		stopCancel()
		closeSFTP()
	}()
	sopt := sessionCopyOptions(opt, s)
	if sopt.ConfirmFlagged != nil {
		origConfirm := sopt.ConfirmFlagged
		sopt.ConfirmFlagged = func(r review.Result) (bool, error) {
			guard.stop()
			ok, cerr := origConfirm(r)
			if cerr == nil && ok {
				guard.arm()
			}
			return ok, cerr
		}
	}
	var res client.CopyResult
	wherePrefix := "to"
	if direction == "from_session" {
		wherePrefix = "from"
		res, err = client.CopyFromSFTP(sc, remotePath, dstArg, sopt)
	} else {
		res, err = client.CopyToSFTP(sc, srcArg, remotePath, sopt)
	}
	guard.stop()
	stopCancel()
	closeSFTP()
	if err != nil {
		var ce *cancelError
		if ctx.Err() != nil && !errors.Is(err, errInterrupted) && !errors.As(err, &ce) {
			return ctx.Err()
		}
		if guard.timedOut() && !errors.Is(err, errInterrupted) && !errors.As(err, &ce) {
			return &client.UserError{
				Msg:  fmt.Sprintf("copy %s %s timed out after %s", wherePrefix, h.Name, transferTimeout),
				Hint: brand.Name + " host doctor " + client.ShellQuote(h.Name),
				Code: "cp_timeout",
				Kind: client.KindTimeout,
			}
		}
		return err
	}
	if asJSON {
		return printJSONCmd(cmd, mapCopyResult(direction, h.Name, *s, srcArg, dstArg, res))
	}
	reportCP(cmd, "Copied", res, fmt.Sprintf("%s %s on %s", wherePrefix, client.CleanLine(s.Name), h.Name))
	return nil
}

// cpMaxFor returns the cp cap for h: the host's own sandbox size when one is
// set, otherwise base. A size that does not parse is an error, so a broken
// setting is never replaced by a default without a word.
func cpMaxFor(settings client.Settings, h client.Host, base int64) (int64, error) {
	sizes, err := client.ResolveSandboxSizes(settings, h)
	if err != nil {
		return 0, err
	}
	if sizes.CPMax > 0 {
		return sizes.CPMax, nil
	}
	return base, nil
}

// sessionCopyOptions limits a walled session's cp to its folders. A mirrored
// session (decision 0061) has its home and workspace at the laptop's paths,
// so ~/ expands to that home and both folders are reachable.
func sessionCopyOptions(base client.CopyOptions, s *client.Session) client.CopyOptions {
	if s == nil || !api.IsWalled(s.Wall) {
		return base
	}
	base.RemoteHome = client.GuestHomeDir
	base.AllowedRemoteRoots = client.WalledCPRoots()
	if s.Wall.GuestHome != "" {
		base.RemoteHome = s.Wall.GuestHome
		base.AllowedRemoteRoots = append(base.AllowedRemoteRoots, s.Wall.GuestHome)
	}
	if s.Wall.WorkspaceGuest != "" {
		base.AllowedRemoteRoots = append(base.AllowedRemoteRoots, s.Wall.WorkspaceGuest)
	}
	return base
}

// resolveCPSession resolves target and checks api.FeatureSFTP over a short-lived
// discovery connection that closes before SFTP opens.
func resolveCPSession(cmd *cobra.Command, target string) (client.Host, *client.Session, error) {
	var (
		host client.Host
		sess *client.Session
	)
	err := withSession(cmd, target, func(_ context.Context, h client.Host, conn *client.Conn, s *client.Session) error {
		if !conn.HasFeature(api.FeatureSFTP) {
			return &client.UserError{
				Msg:  "the helper on " + h.Name + " is too old for SFTP file copy",
				Hint: brand.Name + " host add " + h.Name + " (updates the helper)",
				Code: "helper_old",
			}
		}
		cp := *s
		host, sess = h, &cp
		return nil
	})
	return host, sess, err
}

// parseCPSpec checks whether arg has the remote form <host>/<session>:<path>.
// A local path starting with ./, ../, /, or ~ never counts as remote.
func parseCPSpec(arg string) (host, session, remotePath string, ok bool) {
	if isLocalCPPrefix(arg) {
		return "", "", "", false
	}
	left, right, hasColon := strings.Cut(arg, ":")
	if !hasColon || left == "" {
		return "", "", "", false
	}
	h, s, hasSlash := strings.Cut(left, "/")
	if !hasSlash || h == "" || s == "" || strings.ContainsRune(s, '/') {
		return "", "", "", false
	}
	return h, s, right, true
}

func reportCP(cmd *cobra.Command, verb string, res client.CopyResult, where string) {
	unit := "files"
	if res.Files == 1 {
		unit = "file"
	}
	say(cmd, "%s %d %s (%d bytes) %s.\n", verb, res.Files, unit, res.Bytes, where)
	for _, sk := range res.Skipped {
		say(cmd, "Skipped %s.\n", client.CleanLine(sk))
	}
}
