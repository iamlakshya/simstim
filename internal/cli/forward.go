package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

type forwardPlan struct {
	host         client.Host
	sessionID    string
	walled       bool
	firstForward bool
	leaseID      string
	ownedGrants  []int
	pairs        []client.ForwardPair
}

func forwardCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "forward <host>/<session> [<port>…]",
		Short: "Forward a session's ports to localhost: all, or those you name",
		Long: "Forwards ports from the host to 127.0.0.1 on this machine, through an\n" +
			"SSH connection of its own, until you press Ctrl+C. Write local:remote to\n" +
			"use another local port. Nothing is exposed beyond this machine. For a\n" +
			"walled session, each named port opens a private Unix socket on the host\n" +
			"while forwarded, and omitting ports asks which claimed port to forward.\n" +
			"It refuses to start when your SSH config has a RemoteForward, a Tunnel\n" +
			"or ForkAfterAuthentication yes for the host.",
		Example: "  " + brand.Name + " forward my-vps/auth-fix 3000\n  " + brand.Name + " forward my-vps/auth-fix 8080:3000",
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var plan forwardPlan
			err := withSession(cmd, args[0], func(ctx context.Context, hh client.Host, conn *client.Conn, s *client.Session) error {
				var err error
				plan, err = buildForwardPlan(ctx, cmd, conn, hh, s, args[0], args[1:])
				return err
			})
			if err != nil {
				return err
			}
			if len(plan.pairs) == 0 {
				return nil
			}
			defer revokeForwardGrants(cmd.Context(), plan.host, plan.sessionID, plan.ownedGrants, plan.leaseID)
			return runForward(cmd.Context(), plan)
		},
	}
}

// sessionPorts asks a host for the ports that the session id listens on.
// Tests replace it.
var sessionPorts = func(ctx context.Context, conn *client.Conn, id string) ([]client.Port, error) {
	return conn.Ports(ctx, id)
}

func buildForwardPlan(ctx context.Context, cmd *cobra.Command, conn *client.Conn, h client.Host, s *client.Session, target string, want []string) (forwardPlan, error) {
	if api.IsWalled(s.Wall) {
		return walledForwardPlan(ctx, cmd, conn, h, s, target, want)
	}
	pairs, err := forwardPairs(ctx, conn, h, s, target, want)
	if err != nil {
		return forwardPlan{}, err
	}
	return forwardPlan{host: h, sessionID: s.ID, pairs: pairs}, nil
}

// forwardPairs turns the ports asked for (all the session's ports when none
// are) into pairs of a local and a remote port for an unwalled session.
func forwardPairs(ctx context.Context, conn *client.Conn, h client.Host, s *client.Session, _ string, want []string) ([]client.ForwardPair, error) {
	ports, err := sessionPorts(ctx, conn, s.ID)
	if err != nil {
		return nil, err
	}
	addr := map[int]string{}
	for _, p := range ports {
		addr[p.Port] = p.Address
	}
	if len(want) == 0 {
		for _, p := range ports {
			want = append(want, strconv.Itoa(p.Port))
		}
	}
	if len(want) == 0 {
		return nil, noPortsError(h, s)
	}
	pairs := make([]client.ForwardPair, 0, len(want))
	for _, w := range want {
		lp, rp, explicitLocal, err := parsePortPair(w, h.Name, s)
		if err != nil {
			return nil, err
		}
		if !explicitLocal && !free(ctx, lp) {
			lp = freePort(ctx)
		}
		pairs = append(pairs, client.ForwardPair{Local: lp, RemoteHost: remoteHost(addr[rp]), Remote: rp})
	}
	return pairs, nil
}

// walledForwardPlan builds a forward plan for a walled session (spec 7.4).
// It never auto-forwards guest-claimed ports without an explicit choice, and
// asks the supervisor to open a private host Unix socket for each port.
func walledForwardPlan(ctx context.Context, cmd *cobra.Command, conn *client.Conn, h client.Host, s *client.Session, target string, want []string) (forwardPlan, error) {
	if h.SSH == "" {
		return forwardPlan{}, needsSSHError(h)
	}
	if !conn.HasFeature("port.grant") {
		return forwardPlan{}, &client.UserError{
			Msg:  fmt.Sprintf("the helper on %s is too old to forward ports for walled sessions", h.Name),
			Hint: brand.Name + " host add " + h.Name + " (updates the helper)",
			Code: "wall_helper_old",
		}
	}
	if len(want) == 0 {
		var err error
		want, err = chooseWalledPorts(ctx, cmd, conn, h, s, target)
		if err != nil || len(want) == 0 {
			return forwardPlan{}, err
		}
	}
	parsed := make([]struct {
		lp, rp   int
		explicit bool
	}, 0, len(want))
	for _, w := range want {
		lp, rp, explicit, err := parsePortPair(w, h.Name, s)
		if err != nil {
			return forwardPlan{}, err
		}
		parsed = append(parsed, struct {
			lp, rp   int
			explicit bool
		}{lp: lp, rp: rp, explicit: explicit})
	}
	return grantWalledPairs(ctx, conn, h, s.ID, parsed)
}

func chooseWalledPorts(ctx context.Context, cmd *cobra.Command, conn *client.Conn, h client.Host, s *client.Session, target string) ([]string, error) {
	ports, err := sessionPorts(ctx, conn, s.ID)
	if err != nil {
		return nil, err
	}
	if len(ports) == 0 {
		return nil, noPortsError(h, s)
	}
	p := prompts(cmd)
	if !p.on {
		return nil, &client.UserError{
			Msg:  fmt.Sprintf("forward needs a port for walled session %s on %s (%s), and input is off", shown(nameOf(*s)), shown(h.Name), summarizeClaimedPorts(ports)),
			Hint: fmt.Sprintf("%s forward %s %d", brand.Name, shellWord(target), ports[0].Port),
			Code: "needs_answer",
			Kind: client.KindNeedsAnswer,
		}
	}
	return askWalledPorts(ctx, p, h, s, target, ports)
}

func askWalledPorts(ctx context.Context, p *prompter, h client.Host, s *client.Session, _ string, ports []client.Port) ([]string, error) {
	fmt.Fprintf(p.out, "Ports in %s on %s:\n", shown(nameOf(*s)), shown(h.Name))
	for i, pt := range ports {
		proc := client.CleanLine(pt.Process)
		if proc == "" {
			proc = "-"
		}
		fmt.Fprintf(p.out, "  %d) %-6d %-16s %s [%s]\n", i+1, pt.Port, client.CleanLine(pt.Address), proc, portStateTag(pt))
	}
	ans, err := p.ask(ctx, "Forward which port(s)? (number, port, or Enter for none): ")
	if err != nil {
		return nil, err
	}
	if ans == "" {
		fmt.Fprintln(p.out, "No ports forwarded.")
		return nil, nil
	}
	return resolvePortSelection(ans, h.Name, s, ports)
}

func resolvePortSelection(ans, host string, s *client.Session, ports []client.Port) ([]string, error) {
	fields := strings.FieldsFunc(ans, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' })
	var out []string
	for _, f := range fields {
		if !strings.Contains(f, ":") {
			if idx, err := strconv.Atoi(f); err == nil && idx >= 1 && idx <= len(ports) {
				out = append(out, strconv.Itoa(ports[idx-1].Port))
				continue
			}
		}
		if _, _, _, err := parsePortPair(f, host, s); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

func newForwardLeaseID() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(buf[:])
}

func grantWalledPairs(ctx context.Context, conn *client.Conn, h client.Host, sessionID string, parsed []struct {
	lp, rp   int
	explicit bool
}) (forwardPlan, error) {
	plan := forwardPlan{
		host:      h,
		sessionID: sessionID,
		walled:    true,
		leaseID:   newForwardLeaseID(),
	}
	ownedSet := map[int]bool{}
	for _, item := range parsed {
		grant, err := conn.GrantPortLease(ctx, sessionID, item.rp, plan.leaseID)
		if err != nil {
			revokeWithConn(ctx, conn, h.Name, sessionID, plan.ownedGrants, plan.leaseID)
			return forwardPlan{}, err
		}
		if (grant.Lease != "" || !grant.AlreadyGranted) && !ownedSet[item.rp] {
			ownedSet[item.rp] = true
			plan.ownedGrants = append(plan.ownedGrants, item.rp)
		}
		if grant.FirstForward {
			plan.firstForward = true
		}
		lp := item.lp
		if !item.explicit && !free(ctx, lp) {
			lp = freePort(ctx)
		}
		plan.pairs = append(plan.pairs, client.ForwardPair{Local: lp, Remote: item.rp, RemoteSocket: grant.Socket})
	}
	return plan, nil
}

func revokeWithConn(ctx context.Context, conn *client.Conn, hostName, sessionID string, ports []int, leaseID string) {
	if len(ports) == 0 {
		return
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	var failed []int
	var firstErr error
	for _, port := range ports {
		if err := conn.RevokePortLease(rctx, sessionID, port, leaseID); err != nil && !isPortGrantAlreadyGone(err) {
			failed = append(failed, port)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	if len(failed) > 0 {
		warnForwardRevokeFailed(ctx, hostName, sessionID, failed, firstErr)
	}
}

func revokeForwardGrants(ctx context.Context, h client.Host, sessionID string, ports []int, leaseID string) {
	if len(ports) == 0 {
		return
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	conn, err := client.Dial(rctx, h, false)
	if err != nil {
		warnForwardRevokeFailed(ctx, h.Name, sessionID, ports, err)
		return
	}
	defer conn.Close()
	revokeWithConn(ctx, conn, h.Name, sessionID, ports, leaseID)
}

func isPortGrantAlreadyGone(err error) bool {
	var ue *client.UserError
	if !errors.As(err, &ue) {
		return false
	}
	return ue.Code == "session_gone" || ue.Code == "not_found"
}

func warnForwardRevokeFailed(ctx context.Context, hostName, sessionID string, ports []int, err error) {
	nums := make([]string, len(ports))
	for i, p := range ports {
		nums[i] = strconv.Itoa(p)
	}
	fmt.Fprintf(ioFrom(ctx).ErrOut, "Warning: could not revoke forwarded port(s) %s on %s/%s: %s\n",
		strings.Join(nums, ", "), shown(hostName), shown(sessionID), client.CleanLine(err.Error()))
}

func parsePortPair(w, host string, s *client.Session) (lp, rp int, explicitLocal bool, err error) {
	l, r, ok := strings.Cut(w, ":")
	if !ok {
		r = l
	}
	lp, err1 := strconv.Atoi(l)
	rp, err2 := strconv.Atoi(r)
	if err1 != nil || err2 != nil || lp < 1 || lp > 65535 || rp < 1 || rp > 65535 {
		return 0, 0, false, notAPort(host, s, w)
	}
	return lp, rp, ok, nil
}

// notAPort is the error of w, a word of forward that is neither a port nor
// a pair. Its Try: line forwards a port of the session s on host, by
// host/ID.
func notAPort(host string, s *client.Session, w string) error {
	return &client.UserError{Msg: fmt.Sprintf("%q is not a port or local:remote pair", w), Hint: sessionCommand(host, s.ID, "forward", "3000"), Code: "bad_value", Kind: client.KindUsage}
}

func noPortsError(h client.Host, s *client.Session) error {
	return &client.UserError{
		Msg:  fmt.Sprintf("%s on %s listens on no TCP ports yet", shown(nameOf(*s)), shown(h.Name)),
		Hint: "Start the dev server in the session, or give the port.",
		Code: "no_ports",
	}
}

func needsSSHError(h client.Host) error {
	return &client.UserError{
		Msg:  fmt.Sprintf("forward needs SSH, and %s is reached through %s", h.Name, h.Target()),
		Hint: "Forward from inside the host instead, for example with the provider's own port tools.",
		Code: "needs_ssh",
	}
}

func summarizeClaimedPorts(ports []client.Port) string {
	nums := make([]string, len(ports))
	for i, p := range ports {
		nums[i] = strconv.Itoa(p.Port)
	}
	return "claimed: " + strings.Join(nums, ", ")
}

// runForward forwards the pairs through ssh until Ctrl+C. With input off,
// ssh asks nothing, and does not get the terminal.
func runForward(ctx context.Context, plan forwardPlan) error {
	if plan.host.SSH == "" {
		return needsSSHError(plan.host)
	}
	s := client.NewSSH(ctx, plan.host, true)
	c, err := s.Forward(ctx, plan.pairs)
	if err != nil {
		return err
	}
	ios := ioFrom(ctx)
	for _, p := range plan.pairs {
		fmt.Fprintf(ios.ErrOut, "Forwarding http://localhost:%d → %s:%d\n", p.Local, plan.host.Name, p.Remote)
	}
	if (plan.walled && plan.firstForward) || (!plan.walled && !plan.host.Trusted) {
		fmt.Fprintf(ios.ErrOut, "Note: localhost shares cookies with other local apps across ports. Use http://%s.localhost:%d for a separate origin.\n", plan.sessionID, plan.pairs[0].Local)
	}
	fmt.Fprintln(ios.ErrOut, "Press Ctrl+C to stop.")
	if client.InputAllowed(ctx) {
		c.Stdin = ios.In
	}
	errb := newTailBuffer(maxForwardStderrBytes)
	c.Stdout, c.Stderr = ios.Out, io.MultiWriter(ios.ErrOut, errb)
	releases := make([]func(), 0, len(plan.pairs))
	for _, p := range plan.pairs {
		releases = append(releases, client.RegisterActiveForward(plan.host.Name, plan.sessionID, p.Remote, p.Local))
	}
	defer func() {
		for _, rel := range releases {
			rel()
		}
	}()
	if err := c.Run(); err != nil && ctx.Err() == nil {
		return client.ForwardError(plan.host, err, errb.String())
	}
	return nil
}

const maxForwardStderrBytes = 64 << 10

// tailBuffer retains at most limit trailing bytes written to it so long-lived
// forwarding processes cannot accumulate unbounded stderr diagnostics in memory.
type tailBuffer struct {
	mu    sync.Mutex
	limit int
	buf   []byte
}

func newTailBuffer(limit int) *tailBuffer {
	return &tailBuffer{limit: limit}
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if b.limit <= 0 || n == 0 {
		return n, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if n >= b.limit {
		b.buf = append(b.buf[:0], p[n-b.limit:]...)
		return n, nil
	}
	if excess := len(b.buf) + n - b.limit; excess > 0 {
		copy(b.buf, b.buf[excess:])
		b.buf = b.buf[:len(b.buf)-excess]
	}
	b.buf = append(b.buf, p...)
	return n, nil
}

func (b *tailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

func remoteHost(addr string) string           { return client.ForwardRemoteHost(addr) }
func free(ctx context.Context, port int) bool { return client.LocalPortFree(ctx, port) }
func freePort(ctx context.Context) int        { return client.PickFreeLocalPort(ctx) }
