package egress

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
)

const (
	// egressFeedChunkBytes is the raw chunk size used to stream a host
	// malicious-package feed before "init". At 1 MiB raw (~1.34 MiB base64 JSON),
	// each frame stays well under proto.MaxFrame (4 MiB) even for 32 MiB feeds.
	egressFeedChunkBytes = 1 << 20
	maxEgressFeedBytes   = 32 << 20
)

// FeedChunkArgs carries one chunk of raw host malicious-package feed bytes
// streamed on the ctl stream before the "init" request.
type FeedChunkArgs struct {
	Data []byte `json:"data"`
}

// readInitWithFeed reads zero or more "feed.chunk" ctl requests followed by
// the mandatory "init" request, returning the init request and staged feed bytes.
func readInitWithFeed(r *bufio.Reader, w *proto.Writer) (proto.Request, []byte, error) {
	var staged []byte
	for {
		frame, err := proto.Read(r)
		if err != nil {
			return proto.Request{}, nil, fmt.Errorf("egress: read init frame: %w. Try: send an init request on the ctl stream", err)
		}
		if frame.Type != proto.TRequest {
			return proto.Request{}, nil, fmt.Errorf("egress: unexpected frame type 0x%x before init. Try: send a TRequest with op \"init\"", frame.Type)
		}
		var req proto.Request
		if err := json.Unmarshal(frame.Payload, &req); err != nil {
			_ = w.WriteJSON(proto.TResponse, proto.Response{
				Error: &proto.Error{Code: "bad_init", Message: "invalid ctl request before init", Hint: "send an init request first"},
			})
			return proto.Request{}, nil, fmt.Errorf("egress: decode pre-init request: %w", err)
		}
		switch req.Op {
		case "feed.chunk":
			var chunk FeedChunkArgs
			if err := json.Unmarshal(req.Args, &chunk); err != nil {
				_ = w.WriteJSON(proto.TResponse, proto.Response{
					ID:    req.ID,
					Error: &proto.Error{Code: "bad_args", Message: err.Error(), Hint: "send valid feed.chunk JSON"},
				})
				return proto.Request{}, nil, fmt.Errorf("egress: decode feed.chunk: %w", err)
			}
			if len(staged)+len(chunk.Data) > maxEgressFeedBytes {
				_ = w.WriteJSON(proto.TResponse, proto.Response{
					ID:    req.ID,
					Error: &proto.Error{Code: "feed_too_big", Message: fmt.Sprintf("host feed exceeds %d bytes", maxEgressFeedBytes), Hint: "run host upgrade --feed to refresh the malicious-package feed"},
				})
				return proto.Request{}, nil, fmt.Errorf("egress: host feed exceeds %d bytes", maxEgressFeedBytes)
			}
			staged = append(staged, chunk.Data...)
			if err := w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true}); err != nil {
				return proto.Request{}, nil, fmt.Errorf("egress: ack feed.chunk: %w", err)
			}
		case "init":
			return req, staged, nil
		default:
			_ = w.WriteJSON(proto.TResponse, proto.Response{
				ID:    req.ID,
				Error: &proto.Error{Code: "bad_init", Message: "first ctl op must be init", Hint: "send an init request first"},
			})
			return proto.Request{}, nil, errors.New("egress: first ctl op was not init. Try: send init first")
		}
	}
}

func dispatchCtlRequest(req proto.Request, srv *Server, id string) proto.Response {
	switch req.Op {
	case "policy.ls":
		res, _ := json.Marshal(srv.Holds.Snapshot())
		return proto.Response{ID: req.ID, OK: true, Result: res}
	case "policy.check":
		return handleCtlPolicyCheck(req, srv)
	case "policy.allow":
		return handleCtlAllow(req, srv)
	case "policy.deny":
		return handleCtlDeny(req, srv)
	case "policy.allow_push":
		return handleCtlPush(req, srv, srv.Engine.AllowPush)
	case "policy.deny_push":
		return handleCtlPush(req, srv, srv.Engine.DenyPush)
	case "policy.rm":
		return handleCtlRemove(req, srv)
	case "hold.answer":
		return handleCtlHoldAnswer(req, srv)
	case "policy.refuse":
		return handleCtlHoldRefuse(req, srv)
	case "policy.reload", "policy.replace":
		return handleCtlReload(req, srv)
	case "policy.allow_tools":
		var a AllowToolsArgs
		if err := json.Unmarshal(req.Args, &a); err != nil {
			return proto.Response{ID: req.ID, Error: &proto.Error{Code: "bad_args", Message: err.Error(), Hint: "pass host and tools"}}
		}
		if err := srv.Engine.AllowTools(a.Host, a.Tools); err != nil {
			return proto.Response{ID: req.ID, Error: &proto.Error{Code: "bad_rule", Message: err.Error(), Hint: "pass a valid model host and tool grant names"}}
		}
		srv.Holds.ResetRefusals()
		srv.resetClassifierRefusals()
		res, _ := json.Marshal(srv.Holds.Snapshot())
		return proto.Response{ID: req.ID, OK: true, Result: res}
	case "secrets.arm":
		var a ArmSecretsArgs
		if err := json.Unmarshal(req.Args, &a); err != nil {
			return proto.Response{ID: req.ID, Error: &proto.Error{Code: "bad_args", Message: err.Error(), Hint: "pass secrets"}}
		}
		if err := armCredentials(srv.Secrets, srv.Mint, srv.Engine, a.Secrets); err != nil {
			return proto.Response{ID: req.ID, Error: &proto.Error{Code: "bad_secret", Message: err.Error(), Hint: "check each bound credential"}}
		}
		srv.Redactor.Merge(srv.Secrets.RedactMap())
		srv.Redactor.Merge(srv.Mint.RedactMap())
		srv.CloseDisallowedFlows()
		return proto.Response{ID: req.ID, OK: true}
	case "judge.arm_key":
		var a JudgeKeyArgs
		if err := json.Unmarshal(req.Args, &a); err != nil {
			return proto.Response{ID: req.ID, Error: &proto.Error{Code: "bad_args", Message: err.Error(), Hint: "pass judge key name and value"}}
		}
		srv.judgeKeys.Set(a.Name, a.Value)
		srv.Redactor.Merge(srv.judgeKeys.RedactMap())
		return proto.Response{ID: req.ID, OK: true}
	case "decoys.arm":
		var a ArmDecoysArgs
		if err := json.Unmarshal(req.Args, &a); err != nil {
			return proto.Response{ID: req.ID, Error: &proto.Error{Code: "bad_args", Message: err.Error(), Hint: "pass decoys"}}
		}
		srv.Decoys.Register(a.Decoys)
		srv.Engine.RegisterDecoyHosts(srv.Decoys.Hosts())
		srv.Redactor.Merge(srv.Decoys.RedactMap())
		srv.CloseDisallowedFlows()
		return proto.Response{ID: req.ID, OK: true}
	case "usage":
		res, _ := json.Marshal(srv.Usage.SnapshotWithBudget(srv.Engine.ModelBudget()))
		return proto.Response{ID: req.ID, OK: true, Result: res}
	case "ca.cert":
		res, _ := json.Marshal(InitResult{CACertPEM: srv.CA.CertPEM()})
		return proto.Response{ID: req.ID, OK: true, Result: res}
	case "status":
		d, _ := processDumpable()
		res, _ := json.Marshal(StatusResult{Session: id, Dumpable: d})
		return proto.Response{ID: req.ID, OK: true, Result: res}
	case "sentinels":
		res, _ := json.Marshal(srv.Mint.Sentinels())
		return proto.Response{ID: req.ID, OK: true, Result: res}
	default:
		return proto.Response{
			ID:    req.ID,
			Error: &proto.Error{Code: "unknown_op", Message: fmt.Sprintf("unknown ctl op %q", req.Op), Hint: "use policy.ls, policy.check, policy.allow, policy.deny, policy.allow_push, policy.deny_push, policy.rm, policy.refuse, hold.answer, policy.reload, policy.allow_tools, secrets.arm, usage, ca.cert or status"},
		}
	}
}

func handleCtlPolicyCheck(req proto.Request, srv *Server) proto.Response {
	var a api.PolicyCheckArgs
	if err := json.Unmarshal(req.Args, &a); err != nil {
		return proto.Response{ID: req.ID, Error: &proto.Error{Code: "bad_args", Message: err.Error(), Hint: "pass door and target"}}
	}
	res, _ := json.Marshal(srv.CheckPolicy(a.Door, a.Target, a.Agent))
	return proto.Response{ID: req.ID, OK: true, Result: res}
}

func finishCtlPolicyMutation(reqID uint64, srv *Server, reconcile bool) proto.Response {
	if reconcile {
		srv.Holds.ReconcilePolicy(true)
	}
	srv.resetClassifierRefusals()
	if reconcile {
		srv.CloseDisallowedFlows()
	}
	res, _ := json.Marshal(srv.Holds.Snapshot())
	return proto.Response{ID: reqID, OK: true, Result: res}
}

func handleCtlPush(req proto.Request, srv *Server, apply func(string) error) proto.Response {
	var a TargetArgs
	if err := json.Unmarshal(req.Args, &a); err != nil {
		return proto.Response{ID: req.ID, Error: &proto.Error{Code: "bad_args", Message: err.Error(), Hint: "pass target"}}
	}
	if err := apply(a.Target); err != nil {
		if errors.Is(err, ErrPolicyLocked) {
			return proto.Response{ID: req.ID, Error: &proto.Error{Code: "policy_locked", Message: err.Error(), Hint: "remove any matching lock first"}}
		}
		return proto.Response{ID: req.ID, Error: &proto.Error{Code: "bad_rule", Message: err.Error(), Hint: "pass a repository such as github.com/owner/repo"}}
	}
	return finishCtlPolicyMutation(req.ID, srv, true)
}

func handleCtlAllow(req proto.Request, srv *Server) proto.Response {
	var a TargetArgs
	if err := json.Unmarshal(req.Args, &a); err != nil {
		return proto.Response{ID: req.ID, Error: &proto.Error{Code: "bad_args", Message: err.Error(), Hint: "pass target"}}
	}
	var err error
	reconcile := false
	switch {
	case a.Once:
		err = srv.Holds.AllowOnceTarget(a.Target, a.Count)
	case a.ExpiresAt != nil:
		err = srv.Engine.AllowFor(a.Target, *a.ExpiresAt)
		reconcile = true
	default:
		err = srv.Engine.Allow(a.Target)
		reconcile = true
	}
	if err != nil {
		if errors.Is(err, ErrPolicyLocked) {
			return proto.Response{ID: req.ID, Error: &proto.Error{Code: "policy_locked", Message: err.Error(), Hint: "remove any matching lock first"}}
		}
		return proto.Response{ID: req.ID, Error: &proto.Error{Code: "bad_rule", Message: err.Error(), Hint: "pass a valid host, host:port or CIDR"}}
	}
	return finishCtlPolicyMutation(req.ID, srv, reconcile)
}

func handleCtlDeny(req proto.Request, srv *Server) proto.Response {
	var a TargetArgs
	if err := json.Unmarshal(req.Args, &a); err != nil {
		return proto.Response{ID: req.ID, Error: &proto.Error{Code: "bad_args", Message: err.Error(), Hint: "pass target"}}
	}
	if err := srv.Engine.Deny(a.Target); err != nil {
		return proto.Response{ID: req.ID, Error: &proto.Error{Code: "bad_rule", Message: err.Error(), Hint: "pass a valid host, host:port or CIDR"}}
	}
	return finishCtlPolicyMutation(req.ID, srv, true)
}

func handleCtlRemove(req proto.Request, srv *Server) proto.Response {
	var a TargetArgs
	if err := json.Unmarshal(req.Args, &a); err != nil {
		return proto.Response{ID: req.ID, Error: &proto.Error{Code: "bad_args", Message: err.Error(), Hint: "pass target or rule ID"}}
	}
	removed, err := srv.Engine.RemoveRule(a.Target)
	if err != nil {
		if errors.Is(err, ErrPolicyLocked) {
			return proto.Response{ID: req.ID, Error: &proto.Error{Code: "policy_locked", Message: err.Error(), Hint: "edit [lock] in config.toml"}}
		}
		return proto.Response{ID: req.ID, Error: &proto.Error{Code: "bad_rule", Message: err.Error(), Hint: "pass a rule ID or target from policy ls"}}
	}
	if !removed {
		return proto.Response{ID: req.ID, Error: &proto.Error{Code: "not_found", Message: fmt.Sprintf("no removable session rule matches %q", a.Target), Hint: "List active rules with policy ls"}}
	}
	return finishCtlPolicyMutation(req.ID, srv, true)
}

func handleCtlHoldAnswer(req proto.Request, srv *Server) proto.Response {
	var a HoldAnswerArgs
	if err := json.Unmarshal(req.Args, &a); err != nil {
		return proto.Response{ID: req.ID, Error: &proto.Error{Code: "bad_args", Message: err.Error(), Hint: "pass hold_id and action"}}
	}
	var err error
	resetClassifier := false
	switch a.Action {
	case "once":
		err = srv.Holds.AnswerOnce(a.HoldID)
		resetClassifier = true
	case "session":
		err = srv.Holds.AnswerSession(a.HoldID)
		resetClassifier = true
	case "deny":
		err = srv.Holds.Refuse(a.HoldID)
	default:
		return proto.Response{ID: req.ID, Error: &proto.Error{Code: "bad_args", Message: fmt.Sprintf("unknown hold action %q", a.Action), Hint: "use once, session or deny"}}
	}
	if err != nil {
		if errors.Is(err, ErrPolicyLocked) {
			return proto.Response{ID: req.ID, Error: &proto.Error{Code: "policy_locked", Message: err.Error(), Hint: "remove any matching lock first"}}
		}
		return proto.Response{ID: req.ID, Error: &proto.Error{Code: "not_found", Message: err.Error(), Hint: "List open held requests with policy ls"}}
	}
	if resetClassifier {
		srv.resetClassifierRefusals()
	}
	res, _ := json.Marshal(srv.Holds.Snapshot())
	return proto.Response{ID: req.ID, OK: true, Result: res}
}

func handleCtlHoldRefuse(req proto.Request, srv *Server) proto.Response {
	var a HoldAnswerArgs
	if err := json.Unmarshal(req.Args, &a); err != nil {
		return proto.Response{ID: req.ID, Error: &proto.Error{Code: "bad_args", Message: err.Error(), Hint: "pass hold_id"}}
	}
	if err := srv.Holds.Refuse(a.HoldID); err != nil {
		return proto.Response{ID: req.ID, Error: &proto.Error{Code: "not_found", Message: err.Error(), Hint: "List open held requests with policy ls"}}
	}
	res, _ := json.Marshal(srv.Holds.Snapshot())
	return proto.Response{ID: req.ID, OK: true, Result: res}
}

func handleCtlReload(req proto.Request, srv *Server) proto.Response {
	var a ReloadArgs
	if err := json.Unmarshal(req.Args, &a); err != nil {
		return proto.Response{ID: req.ID, Error: &proto.Error{Code: "bad_args", Message: err.Error(), Hint: "pass policy_toml"}}
	}
	cfg, err := ParsePolicy([]byte(a.PolicyTOML))
	if err != nil {
		return proto.Response{ID: req.ID, Error: &proto.Error{Code: "bad_policy", Message: err.Error(), Hint: "fix the policy TOML"}}
	}
	if err := srv.ReloadPolicyWithGrants(cfg, a.TimedGrants); err != nil {
		code := "bad_policy"
		hint := "fix the policy fields"
		if errors.Is(err, ErrPolicyLocked) {
			code = "policy_locked"
			hint = "remove any matching lock first"
		}
		return proto.Response{ID: req.ID, Error: &proto.Error{Code: code, Message: err.Error(), Hint: hint}}
	}
	res, _ := json.Marshal(srv.Holds.Snapshot())
	return proto.Response{ID: req.ID, OK: true, Result: res}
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
	// Validate every bound-host list up front before mutating SecretStore,
	// MintRegistry, or Engine so a bad credential fails atomically without
	// activating earlier secrets or skipping Redactor.Merge.
	if mint != nil {
		for _, c := range creds {
			if len(c.Hosts) == 0 || len(c.Value) == 0 {
				continue
			}
			if _, err := validateBoundHosts(c.Hosts); err != nil {
				return err
			}
		}
	}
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
