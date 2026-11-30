package egress

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/egress/classify"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
)

// EgressOpener defines the stream directions on the socket pair between the
// supervisor and the egress process: the supervisor opens ctl, egress and dns
// streams, and the egress process accepts them without listening on any port.
var EgressOpener = map[link.Kind]link.Side{
	link.KindCtl:    link.Supervisor,
	link.KindEgress: link.Supervisor,
	link.KindDNS:    link.Supervisor,
}

// StreamHeader is the JSON header carried on each KindEgress link stream.
type StreamHeader struct {
	Via  string `json:"via,omitempty"`  // "explicit" (default) or "transparent"
	Host string `json:"host,omitempty"` // transparent mode destination host or synthetic IP
	Port int    `json:"port,omitempty"` // transparent mode destination port
}

// StartArgs is sent by the supervisor on the ctl stream as the "init" request
// before any network flow is dispatched.
type StartArgs struct {
	PolicyTOML     string               `json:"policy_toml,omitempty"`
	Session        string               `json:"session,omitempty"`
	SessionID      string               `json:"session_id,omitempty"`
	Agent          string               `json:"agent,omitempty"`
	Profile        string               `json:"profile,omitempty"`
	Repo           string               `json:"repo,omitempty"`
	Ecosystems     []string             `json:"ecosystems,omitempty"`
	Task           string               `json:"task,omitempty"`
	DNSMode        DNSMode              `json:"dns_mode,omitempty"`
	ExposedSecrets map[string]string    `json:"exposed_secrets,omitempty"`
	GatewayRoutes  []GatewayRouteConfig `json:"gateway_routes,omitempty"`
	BoundSecrets   []BoundCredential    `json:"bound_secrets,omitempty"`
	Decoys         []DecoyTripwire      `json:"decoys,omitempty"`
	InitialUsage   *UsageSummary        `json:"initial_usage,omitempty"`
	FeedData       []byte               `json:"feed_data,omitempty"`
}

// TargetArgs is the payload of live "policy.allow", "policy.deny" and
// "policy.rm" requests.
type TargetArgs struct {
	Target    string     `json:"target"`
	Once      bool       `json:"once,omitempty"`
	Count     int        `json:"count,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// HoldAnswerArgs is the payload of live "hold.answer" and "policy.refuse" requests.
type HoldAnswerArgs struct {
	HoldID string `json:"hold_id"`
	Action string `json:"action,omitempty"` // "once", "session" or "deny"
}

// ReloadArgs is the payload of a live "policy.reload" request.
type ReloadArgs struct {
	PolicyTOML string `json:"policy_toml"`
}

// ArmSecretsArgs is the payload of a live "secrets.arm" request.
type ArmSecretsArgs struct {
	Secrets []BoundCredential `json:"secrets"`
}

// AllowToolsArgs is the payload of a live "policy.allow_tools" request.
type AllowToolsArgs struct {
	Host  string   `json:"host"`
	Tools []string `json:"tools"`
}

// InitResult is returned by the "init" ctl request. It carries only the public
// session CA certificate PEM, never private key material (decision 0032).
type InitResult struct {
	CACertPEM string `json:"ca_cert_pem,omitempty"`
}

// StatusResult is returned by the "status" ctl request.
type StatusResult struct {
	Session  string `json:"session"`
	Dumpable int    `json:"dumpable"`
}

// Run is the entry point of the host helper's "egress" subcommand (spec 5.4).
// It hardens the process (PR_SET_DUMPABLE=0, RLIMIT_CORE=0), attaches to the
// supervisor socket pair on file descriptor 3, and serves streams until the
// socket closes. It never opens a TCP or UDP listening port.
func Run(id string) error {
	if err := hardenProcess(); err != nil {
		return err
	}
	f := os.NewFile(3, "egress-link")
	if f == nil {
		return errors.New("egress: file descriptor 3 is not open. Try: start egress from the session supervisor with a socket pair on fd 3")
	}
	conn, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		return fmt.Errorf("egress: attach to socket pair on fd 3: %w. Try: pass a Unix socket pair on fd 3", err)
	}
	defer func() { _ = conn.Close() }()
	return RunOnConn(context.Background(), id, conn, nil)
}

// RunOnConn serves the egress protocol over conn (one end of a socket pair to
// the supervisor). Optional baseOpts can inject a test Resolver, Dialer or
// AddressPolicy; nil uses production defaults.
func RunOnConn(ctx context.Context, id string, conn net.Conn, baseOpts *ServerOptions) error {
	sess := link.New(conn, link.Guest, link.Options{Opener: EgressOpener})
	defer func() { _ = sess.Close() }()

	ctl, err := sess.Accept(ctx)
	if err != nil {
		return fmt.Errorf("egress: accept ctl stream: %w. Try: check that the supervisor opened the ctl stream", err)
	}
	if ctl.Kind() != link.KindCtl {
		_ = ctl.Close()
		return fmt.Errorf("egress: first stream was %q, want ctl. Try: open ctl before sending flows", ctl.Kind())
	}

	ctlReader := bufio.NewReader(ctl)
	ctlWriter := proto.NewWriter(ctl)

	srv, err := handleInit(ctlReader, ctlWriter, id, baseOpts)
	if err != nil {
		_ = ctl.Close()
		return err
	}
	defer srv.Close()

	return serveLink(ctx, sess, ctl, ctlReader, ctlWriter, srv, id)
}

func handleInit(r *bufio.Reader, w *proto.Writer, id string, baseOpts *ServerOptions) (*Server, error) {
	req, stagedFeed, err := readInitWithFeed(r, w)
	if err != nil {
		return nil, err
	}
	var args StartArgs
	if len(req.Args) > 0 {
		if err := json.Unmarshal(req.Args, &args); err != nil {
			_ = w.WriteJSON(proto.TResponse, proto.Response{
				ID:    req.ID,
				Error: &proto.Error{Code: "bad_init", Message: err.Error(), Hint: "send valid StartArgs JSON"},
			})
			return nil, fmt.Errorf("egress: decode init args: %w", err)
		}
	}
	cfg, err := buildInitConfig(args, id)
	if err != nil {
		_ = w.WriteJSON(proto.TResponse, proto.Response{
			ID:    req.ID,
			Error: &proto.Error{Code: "bad_policy", Message: err.Error(), Hint: "fix the session policy TOML"},
		})
		return nil, err
	}
	eng, err := NewEngine(cfg)
	if err != nil {
		_ = w.WriteJSON(proto.TResponse, proto.Response{
			ID:    req.ID,
			Error: &proto.Error{Code: "bad_policy", Message: err.Error(), Hint: "fix the session policy TOML"},
		})
		return nil, err
	}

	secrets := NewSecretStore()
	mint, err := NewMintRegistry()
	if err != nil {
		secrets.Close()
		_ = w.WriteJSON(proto.TResponse, proto.Response{
			ID:    req.ID,
			Error: &proto.Error{Code: "init_failed", Message: err.Error(), Hint: "check embedded secret patterns"},
		})
		return nil, err
	}
	if len(args.BoundSecrets) > 0 {
		if err := armCredentials(secrets, mint, eng, args.BoundSecrets); err != nil {
			secrets.Close()
			mint.Close()
			_ = w.WriteJSON(proto.TResponse, proto.Response{
				ID:    req.ID,
				Error: &proto.Error{Code: "bad_secret", Message: err.Error(), Hint: "check the bound secret route, hosts, header and value"},
			})
			return nil, err
		}
	}
	redactor := NewRedactor(args.ExposedSecrets)
	redactor.Merge(secrets.RedactMap())
	redactor.Merge(mint.RedactMap())
	decoys := NewDecoyRegistry()
	if len(args.Decoys) > 0 {
		decoys.Register(args.Decoys)
		redactor.Merge(decoys.RedactMap())
	}

	usage := NewUsageTracker()
	if args.InitialUsage != nil {
		usage.Seed(*args.InitialUsage)
	}

	feedRaw := stagedFeed
	if len(feedRaw) == 0 {
		feedRaw = args.FeedData
	}
	var rgOpts *RegistryGateOptions
	if len(feedRaw) > 0 {
		// Unreadable or corrupt host feed bytes fall back cleanly to the
		// built-in feed compiled into the binary rather than blocking startup.
		if feedIdx, ferr := LoadFeedIndex(feedRaw); ferr == nil {
			rgOpts = &RegistryGateOptions{Feed: feedIdx}
		}
	}

	opts := ServerOptions{
		Engine:           eng,
		Redactor:         redactor,
		Secrets:          secrets,
		Mint:             mint,
		Decoys:           decoys,
		Usage:            usage,
		GatewayRoutes:    args.GatewayRoutes,
		RegistryGateOpts: rgOpts,
		DNSMode:          args.DNSMode,
		ClassifierSession: classify.SessionContext{
			Agent:      args.Agent,
			Profile:    args.Profile,
			Repo:       args.Repo,
			Ecosystems: args.Ecosystems,
			Task:       args.Task,
		},
		Audit: func(ev AuditEvent) {
			_ = w.WriteJSON(proto.TEvent, ev)
		},
		HoldSink: func(ev HoldStateEvent) {
			_ = w.WriteJSON(proto.TEvent, ev)
		},
	}
	applyBaseServerOpts(&opts, baseOpts, eng, redactor, args.BoundSecrets, rgOpts)
	srv, err := NewServer(opts)
	if err != nil {
		secrets.Close()
		mint.Close()
		decoys.Close()
		_ = w.WriteJSON(proto.TResponse, proto.Response{
			ID:    req.ID,
			Error: &proto.Error{Code: "init_failed", Message: err.Error(), Hint: "check host network interfaces"},
		})
		return nil, err
	}
	initRes, _ := json.Marshal(InitResult{CACertPEM: srv.CA.CertPEM()})
	if err := w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: initRes}); err != nil {
		srv.Close()
		return nil, fmt.Errorf("egress: write init response: %w", err)
	}
	return srv, nil
}

func serveLink(ctx context.Context, sess *link.Session, ctl *link.Stream, ctlReader *bufio.Reader, ctlWriter *proto.Writer, srv *Server, id string) error {
	serveCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	lis := newStreamListener("egress-" + id)
	httpSrv := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 15 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return serveCtx },
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = httpSrv.Serve(lis)
	}()
	go func() {
		defer wg.Done()
		defer cancel()
		serveCtlLoop(ctlReader, ctlWriter, srv, id)
	}()
	if srv.Addrs != nil && srv.Addrs.CanRefresh() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			t := time.NewTicker(srv.Addrs.RefreshPeriod())
			defer t.Stop()
			for {
				select {
				case <-serveCtx.Done():
					return
				case <-t.C:
					srv.Addrs.RefreshHostAddrs()
				}
			}
		}()
	}

	for {
		st, err := sess.Accept(serveCtx)
		if err != nil {
			break
		}
		switch st.Kind() {
		case link.KindEgress:
			dispatchEgressStream(serveCtx, lis, srv, st, &wg)
		case link.KindDNS:
			wg.Add(1)
			go func(stream *link.Stream) {
				defer wg.Done()
				srv.DNS.ServeStream(serveCtx, stream)
			}(st)
		default:
			_ = st.Close()
		}
	}

	cancel()
	_ = lis.Close()
	_ = httpSrv.Close()
	_ = ctl.Close()
	sessErr := sess.Err()
	_ = sess.Close()
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return err
	}
	if sessErr != nil && !errors.Is(sessErr, link.ErrLinkClosed) && !errors.Is(sessErr, net.ErrClosed) {
		return sessErr
	}
	return nil
}

func dispatchEgressStream(ctx context.Context, lis *streamListener, srv *Server, st *link.Stream, wg *sync.WaitGroup) {
	var hdr StreamHeader
	if err := st.Header(&hdr); err != nil {
		_ = st.Close()
		return
	}
	if hdr.Via == "transparent" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			srv.HandleTransparent(ctx, st, hdr.Host, hdr.Port)
		}()
		return
	}
	if err := lis.Enqueue(st); err != nil {
		_ = st.Close()
	}
}

func serveCtlLoop(r *bufio.Reader, w *proto.Writer, srv *Server, id string) {
	for {
		frame, err := proto.Read(r)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				_ = w.WriteJSON(proto.TError, proto.Error{Code: "ctl_read", Message: err.Error()})
			}
			return
		}
		if frame.Type != proto.TRequest {
			continue
		}
		var req proto.Request
		if err := json.Unmarshal(frame.Payload, &req); err != nil {
			continue
		}
		_ = w.WriteJSON(proto.TResponse, handleCtlRequest(req, srv, id))
	}
}

func handleCtlRequest(req proto.Request, srv *Server, id string) proto.Response {
	return dispatchCtlRequest(req, srv, id)
}

func buildInitConfig(args StartArgs, id string) (Config, error) {
	cfg := Config{Session: args.Session, SessionID: args.SessionID, Agent: args.Agent}
	if args.PolicyTOML != "" {
		parsed, err := ParsePolicy([]byte(args.PolicyTOML))
		if err != nil {
			return Config{}, err
		}
		cfg = parsed
		if cfg.Session == "" {
			cfg.Session = args.Session
		}
		if cfg.SessionID == "" {
			cfg.SessionID = args.SessionID
		}
		if cfg.Agent == "" {
			cfg.Agent = args.Agent
		}
	}
	if cfg.Session == "" {
		cfg.Session = id
	}
	if cfg.SessionID == "" {
		cfg.SessionID = id
	}
	return cfg, nil
}

func applyBaseServerOpts(opts, base *ServerOptions, eng *Engine, redactor *Redactor, bound []BoundCredential, rgOpts *RegistryGateOptions) {
	if base == nil {
		return
	}
	opts.Addrs = base.Addrs
	opts.Dialer = base.Dialer
	opts.UploadBudget = base.UploadBudget
	opts.CA = base.CA
	opts.UpstreamTLS = base.UpstreamTLS
	opts.SNITimeout = base.SNITimeout
	opts.NonproxyHandler = base.NonproxyHandler
	opts.GatewayTLS = base.GatewayTLS
	opts.HoldClock = base.HoldClock
	opts.Holds = base.Holds
	if base.RegistryGate != nil {
		opts.RegistryGate = base.RegistryGate
	}
	if base.RegistryGateOpts != nil {
		merged := *base.RegistryGateOpts
		if rgOpts != nil && merged.Feed == nil {
			merged.Feed = rgOpts.Feed
		}
		opts.RegistryGateOpts = &merged
	}
	opts.Classifier = base.Classifier
	opts.Judge = base.Judge
	opts.JudgeTLS = base.JudgeTLS
	opts.TransparentJudgeWait = base.TransparentJudgeWait
	if opts.ClassifierSession.Agent == "" && opts.ClassifierSession.Task == "" && opts.ClassifierSession.Repo == "" && opts.ClassifierSession.Profile == "" {
		opts.ClassifierSession = base.ClassifierSession
	}
	if base.HoldSink != nil {
		prev := opts.HoldSink
		ext := base.HoldSink
		opts.HoldSink = func(ev HoldStateEvent) {
			prev(ev)
			ext(ev)
		}
	}
	if base.Mint != nil {
		opts.Mint = base.Mint
		if len(bound) > 0 {
			_ = armCredentials(nil, base.Mint, eng, bound)
		}
		redactor.Merge(base.Mint.RedactMap())
	}
	if base.Decoys != nil {
		opts.Decoys = base.Decoys
		redactor.Merge(base.Decoys.RedactMap())
	}
	if len(opts.GatewayRoutes) == 0 {
		opts.GatewayRoutes = base.GatewayRoutes
	}
	if base.Dialer != nil && base.Dialer.Engine == nil {
		base.Dialer.Engine = eng
	}
}

func armCredentials(secrets *SecretStore, mint *MintRegistry, eng *Engine, creds []BoundCredential) error {
	if secrets != nil {
		if err := secrets.Arm(creds); err != nil {
			return err
		}
	}
	if mint == nil {
		return nil
	}
	for _, c := range creds {
		if len(c.Hosts) == 0 {
			continue
		}
		if _, err := mint.RegisterBoundHostSentinel(c.Hosts, c.Name, c.Header, c.Format, string(c.Value), c.Sentinel); err != nil {
			return err
		}
		if eng != nil {
			eng.RegisterBoundHosts(c.Hosts)
		}
	}
	return nil
}
