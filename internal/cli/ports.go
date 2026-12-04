package cli

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/ring"
)

// Test hooks for `ports --open`.
var (
	openBrowser         = client.OpenBrowser
	lookupActiveForward = func(st *client.Store, host, session string, remotePort int) (client.ActiveForward, bool) {
		return st.LookupActiveForward(host, session, remotePort)
	}
	portsWaitForwardReady = waitLocalForwardReady
)

func portsCmd() *cobra.Command {
	var asJSON bool
	var openPort string
	cmd := &cobra.Command{
		Use:   "ports <host>/<session>",
		Short: "List the TCP ports a session's processes listen on",
		Long: "Lists the TCP ports a session's processes listen on.\n" +
			"Pass --open <port> to open the port in your browser at http://<id>.localhost:<local-port>.\n" +
			"If this laptop is already forwarding that port (from an active attach or forward command),\n" +
			"ports --open reuses it and exits. Otherwise it forwards the port until you press Ctrl+C.",
		Example: "  " + brand.Name + " ports my-vps/auth-fix\n" +
			"  " + brand.Name + " ports my-vps/auth-fix --json\n" +
			"  " + brand.Name + " ports my-vps/auth-fix --open 3000",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("open") {
				return runPortsOpen(cmd, args[0], openPort, asJSON)
			}
			return withSession(cmd, args[0], func(ctx context.Context, h client.Host, conn *client.Conn, s *client.Session) error {
				ports, err := sessionPorts(ctx, conn, s.ID)
				if err != nil {
					return err
				}
				if asJSON {
					return printJSONCmd(cmd, mapPortsResult(h.Name, s.Name, s.ID, ports))
				}
				if len(ports) == 0 {
					say(cmd, "%s on %s listens on no TCP ports.\n", shown(nameOf(*s)), shown(h.Name))
					return nil
				}
				printPorts(ioOf(cmd).Out, ports)
				return nil
			})
		},
	}
	addJSON(cmd, &asJSON)
	cmd.Flags().StringVar(&openPort, "open", "", "open the forwarded URL for a `port` in your browser")
	return cmd
}

func runPortsOpen(cmd *cobra.Command, target, rawPort string, asJSON bool) error {
	if asJSON {
		portHint := "3000"
		if n, err := strconv.Atoi(strings.TrimSpace(rawPort)); err == nil && n >= 1 && n <= 65535 {
			portHint = strconv.Itoa(n)
		}
		return &client.UserError{
			Msg:  "--open cannot be combined with --json",
			Hint: fmt.Sprintf("%s ports %s --open %s", brand.Name, typedAddress(target), portHint),
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	remotePort, err := parseSinglePort(rawPort, target)
	if err != nil {
		return err
	}

	st := storeOf(cmd)
	var existingURL string
	var existingHost string
	var plan forwardPlan
	var openURL string
	err = withSession(cmd, target, func(ctx context.Context, h client.Host, conn *client.Conn, s *client.Session) error {
		if active, ok := lookupActiveForward(st, h.Name, s.ID, remotePort); ok {
			u, uerr := client.ForwardOriginURL(s.ID, active.LocalPort)
			if uerr != nil {
				return uerr
			}
			existingURL = u
			existingHost = h.Name
			return nil
		}
		if h.SSH == "" {
			return needsSSHError(h)
		}
		ports, perr := sessionPorts(ctx, conn, s.ID)
		if perr != nil {
			return perr
		}
		if err := ensurePortListening(h, s, ports, remotePort); err != nil {
			return err
		}
		p, berr := buildForwardPlan(ctx, cmd, conn, h, s, target, []string{strconv.Itoa(remotePort)})
		if berr != nil {
			return berr
		}
		if len(p.pairs) == 0 {
			return nil
		}
		u, uerr := client.ForwardOriginURL(s.ID, p.pairs[0].Local)
		if uerr != nil {
			revokeWithConn(ctx, conn, h.Name, s.ID, p.ownedGrants, p.leaseID)
			return uerr
		}
		plan = p
		openURL = u
		return nil
	})
	if err != nil {
		return err
	}
	if existingURL != "" {
		if err := openBrowser(cmd.Context(), existingURL); err != nil {
			return err
		}
		say(cmd, "Opened %s (forwarding %s:%d).\n", existingURL, shown(existingHost), remotePort)
		return nil
	}
	if len(plan.pairs) == 0 {
		return nil
	}
	defer revokeForwardGrants(cmd.Context(), plan.host, plan.sessionID, plan.ownedGrants, plan.leaseID)
	return runForwardAndOpen(client.WithStore(cmd.Context(), st), plan, openURL)
}

func parseSinglePort(raw, target string) (int, error) {
	s := strings.TrimSpace(raw)
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, &client.UserError{
			Msg:  fmt.Sprintf("%q is not a valid port number", raw),
			Hint: fmt.Sprintf("%s ports %s --open 3000", brand.Name, typedAddress(target)),
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	return n, nil
}

func ensurePortListening(h client.Host, s *client.Session, ports []client.Port, want int) error {
	walled := api.IsWalled(s.Wall)
	var active []client.Port
	for _, p := range ports {
		if walled && !p.Claimed && !p.Granted {
			continue
		}
		active = append(active, p)
		if p.Port == want {
			return nil
		}
	}
	if len(active) == 0 {
		return noPortsError(h, s)
	}
	nums := make([]string, len(active))
	for i, p := range active {
		nums[i] = strconv.Itoa(p.Port)
	}
	return &client.UserError{
		Msg:  fmt.Sprintf("port %d is not listening in %s on %s", want, shown(nameOf(*s)), shown(h.Name)),
		Hint: fmt.Sprintf("%s ports %s (listening: %s)", brand.Name, client.CommandTarget(h.Name, s.ID), strings.Join(nums, ", ")),
		Code: "port_not_found",
		Kind: client.KindNotFound,
	}
}

func runForwardAndOpen(ctx context.Context, plan forwardPlan, rawURL string) error {
	if plan.host.SSH == "" {
		return needsSSHError(plan.host)
	}
	cmdCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	s := client.NewSSH(cmdCtx, plan.host, true)
	c, err := s.Forward(cmdCtx, plan.pairs)
	if err != nil {
		return err
	}
	ios := ioFrom(ctx)
	pair := plan.pairs[0]
	if pair.Local != pair.Remote {
		fmt.Fprintf(ios.ErrOut, "Forwarding %s → %s:%d (port %d was busy)\n", rawURL, plan.host.Name, pair.Remote, pair.Remote)
	} else {
		fmt.Fprintf(ios.ErrOut, "Forwarding %s → %s:%d\n", rawURL, plan.host.Name, pair.Remote)
	}
	fmt.Fprintln(ios.ErrOut, "Press Ctrl+C to stop.")
	if client.InputAllowed(cmdCtx) {
		c.Stdin = ios.In
	}
	errb := ring.NewTailBuffer(maxForwardStderrBytes)
	c.Stdout, c.Stderr = ios.Out, io.MultiWriter(ios.ErrOut, errb)
	if err := c.Start(); err != nil {
		return client.ForwardErrorContext(ctx, plan.host, err, errb.String())
	}
	release := client.StoreFromContext(ctx).RegisterActiveForward(plan.host.Name, plan.sessionID, pair.Remote, pair.Local)
	defer release()

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- c.Wait()
	}()

	exited, waitErr := portsWaitForwardReady(cmdCtx, pair.Local, waitCh)
	if ctx.Err() != nil {
		cancel()
		if !exited {
			<-waitCh
		}
		return nil
	}
	if exited && waitErr != nil {
		return client.ForwardErrorContext(ctx, plan.host, waitErr, errb.String())
	}
	if err := openBrowser(cmdCtx, rawURL); err != nil {
		cancel()
		if !exited {
			<-waitCh
		}
		return err
	}
	fmt.Fprintf(ios.ErrOut, "Opened %s\n", rawURL)
	if exited {
		return nil
	}
	if err := <-waitCh; err != nil && ctx.Err() == nil {
		return client.ForwardErrorContext(ctx, plan.host, err, errb.String())
	}
	return nil
}

// waitLocalForwardReady waits briefly until 127.0.0.1:localPort accepts a
// connection or waitCh completes so the browser opens after ssh binds the port.
func waitLocalForwardReady(ctx context.Context, localPort int, waitCh <-chan error) (exited bool, err error) {
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	addr := fmt.Sprintf("127.0.0.1:%d", localPort)
	var d net.Dialer
	for {
		select {
		case err := <-waitCh:
			return true, err
		case <-ctx.Done():
			return false, nil
		case <-deadline.C:
			return false, nil
		case <-ticker.C:
			dctx, dcancel := context.WithTimeout(ctx, 100*time.Millisecond)
			conn, derr := d.DialContext(dctx, "tcp", addr)
			dcancel()
			if derr == nil {
				_ = conn.Close()
				return false, nil
			}
		}
	}
}
