package stdioapi

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/schema"
)

type methodHandler func(ctx context.Context, call methodCall, params json.RawMessage) (result any, afterSend func(delivered bool), err error)

type methodSpec struct {
	meta    schema.APIDiscoverMethod
	handler methodHandler
}

func (s *Server) registerMethods() {
	list := []methodSpec{
		experimentalMethod[schema.APIEmptyParams](
			"api.discover", "read", "api_discover", nil,
			"Describe client version, capability level, methods and schema versions.",
			handleDiscover,
		),
		experimentalMethod[schema.APIEmptyParams](
			"hosts.list", "read", "api_hosts", nil,
			"List saved hosts from hosts.toml in canonical snake_case form.",
			handleHostsList,
		),
		experimentalMethod[schema.APIHostRemoveParams](
			"hosts.remove", "mutate", "host_rm", []string{"api.progress"},
			"Forget a saved host, destroy its created machine or purge it under the host lock.",
			handleHostsRemove,
		),
		experimentalMethod[schema.APISessionListParams](
			"sessions.list", "read", "api_sessions", nil,
			"List sessions on one host or across all saved hosts without waking stopped hosts.",
			handleSessionsList,
		),
		experimentalMethod[schema.APISessionAddressParams](
			"sessions.show", "read", "session", nil,
			"Describe one session and its live policy snapshot without waking stopped hosts.",
			handleSessionsShow,
		),
		experimentalMethod[schema.APISessionPeekParams](
			"sessions.peek", "read", "api_session_peek", nil,
			"Read a session's last screen as plain text without waking stopped hosts (marked untrusted).",
			handleSessionsPeek,
		),
		experimentalMethod[schema.APISessionStartParams](
			"sessions.start", "mutate", "session", []string{"api.progress"},
			"Start a detached session through the shared engine without weakening walls or exposing secrets.",
			handleSessionsStart,
		),
		experimentalMethod[schema.APISessionSendParams](
			"sessions.send", "mutate", "session", nil,
			"Type text into a running session without attaching, optionally waiting for a state.",
			handleSessionsSend,
		),
		experimentalMethod[schema.APISessionAddressParams](
			"sessions.stop", "mutate", "session", nil,
			"Stop a session while keeping its files, worktree and conversation for later resume.",
			handleSessionsStop,
		),
		experimentalMethod[schema.APIEventsWatchParams](
			"events.watch", "stream", "api_events_watch", []string{"events.event", "events.closed"},
			"Read recent session events or open a live events.event notification stream.",
			handleEventsWatch,
		),
		experimentalMethod[schema.APIEventsUnwatchParams](
			"events.unwatch", "stream", "api_events_unwatch", nil,
			"Cancel an active events.watch notification stream by subscription_id.",
			handleEventsUnwatch,
		),
	}
	s.methods = make(map[string]methodSpec, len(list))
	s.order = make([]string, 0, len(list))
	for _, m := range list {
		s.methods[m.meta.Name] = m
		s.order = append(s.order, m.meta.Name)
	}
}

func experimentalMethod[P any](
	name, kind, resultSchema string,
	notifications []string,
	summary string,
	handler methodHandler,
) methodSpec {
	var schemaID string
	if entry, ok := schema.Lookup(resultSchema); ok {
		schemaID = entry.ID()
	}
	return methodSpec{
		meta: schema.APIDiscoverMethod{
			Name:           name,
			Summary:        summary,
			Tier:           schema.TierExperimental,
			Experimental:   true,
			Kind:           kind,
			Params:         schema.APIMethodParamsFor[P](),
			ResultSchema:   resultSchema,
			ResultSchemaID: schemaID,
			Notifications:  notifications,
		},
		handler: handler,
	}
}

func handleDiscover(_ context.Context, call methodCall, raw json.RawMessage) (any, func(bool), error) {
	s := call.server
	if _, err := decodeParams[schema.APIEmptyParams](raw); err != nil {
		return nil, nil, err
	}
	methods := make([]schema.APIDiscoverMethod, 0, len(s.order))
	for _, name := range s.order {
		methods = append(methods, s.methods[name].meta)
	}
	reg := schema.Registry()
	schemas := make(map[string]int, len(reg))
	for _, e := range reg {
		schemas[e.Name] = e.Version
	}
	return schema.APIDiscoverResult{
		V:             schema.Version,
		Version:       s.version,
		Protocol:      s.protocol,
		APILevel:      schema.StdioAPILevel,
		APICompatible: schema.StdioAPICompatible,
		Experimental:  true,
		Methods:       methods,
		Schemas:       schemas,
	}, nil, nil
}

func handleHostsList(ctx context.Context, call methodCall, raw json.RawMessage) (any, func(bool), error) {
	if _, err := decodeParams[schema.APIEmptyParams](raw); err != nil {
		return nil, nil, err
	}
	hosts, err := call.server.engine.ListHosts(ctx)
	if err != nil {
		return nil, nil, err
	}
	return engine.MapHostList(hosts), nil, nil
}

func handleHostsRemove(ctx context.Context, call methodCall, raw json.RawMessage) (any, func(bool), error) {
	p, err := decodeParams[schema.APIHostRemoveParams](raw)
	if err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(p.Host) == "" {
		return nil, nil, invalidParamsError("host is required", "Pass a saved host name in params.host (call hosts.list to see saved hosts).")
	}
	res, rerr := call.server.engine.RemoveHost(ctx, engine.RemoveHostRequest{
		Host:         p.Host,
		Op:           "api",
		Destroy:      p.Destroy,
		Purge:        p.Purge,
		Force:        p.Force,
		Confirm:      p.Confirm,
		DeleteLogins: p.DeleteLogins,
		RootStep:     p.RootStep,
		Interactive:  false,
	}, call.obs)
	if rerr != nil {
		return nil, nil, rerr
	}
	return res.ToSchema(), nil, nil
}

func handleSessionsList(ctx context.Context, call methodCall, raw json.RawMessage) (any, func(bool), error) {
	p, err := decodeParams[schema.APISessionListParams](raw)
	if err != nil {
		return nil, nil, err
	}
	if p.Limit < 0 {
		return nil, nil, invalidParamsError(fmt.Sprintf("limit must be zero or positive, not %d", p.Limit), "Omit limit or pass a positive session count.")
	}
	res, lerr := call.server.engine.ListSessions(ctx, engine.ListSessionsRequest{Host: p.Host})
	if lerr != nil {
		return nil, nil, lerr
	}
	out := res.ToSchema()
	if p.Limit > 0 {
		rem := p.Limit
		for i := range out.Hosts {
			if len(out.Hosts[i].Sessions) > rem {
				out.Hosts[i].Sessions = out.Hosts[i].Sessions[:rem]
			}
			rem -= len(out.Hosts[i].Sessions)
		}
	}
	return out, nil, nil
}

func handleSessionsShow(ctx context.Context, call methodCall, raw json.RawMessage) (any, func(bool), error) {
	p, err := decodeParams[schema.APISessionAddressParams](raw)
	if err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(p.Session) == "" {
		return nil, nil, invalidParamsError("session is required", "Pass a <host>/<id> address or session name in params.session.")
	}
	res, serr := call.server.engine.ShowSession(ctx, engine.ShowSessionRequest{Session: p.Session})
	if serr != nil {
		return nil, nil, serr
	}
	return res.ToSchema(), nil, nil
}

func handleSessionsPeek(ctx context.Context, call methodCall, raw json.RawMessage) (any, func(bool), error) {
	p, err := decodeParams[schema.APISessionPeekParams](raw)
	if err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(p.Session) == "" {
		return nil, nil, invalidParamsError("session is required", "Pass a <host>/<id> address or session name in params.session.")
	}
	if p.MaxBytes < 0 {
		return nil, nil, invalidParamsError(fmt.Sprintf("max_bytes must be zero or positive, not %d", p.MaxBytes), "Omit max_bytes or pass a positive byte count up to 262144.")
	}
	res, perr := call.server.engine.PeekSession(ctx, engine.PeekSessionRequest{
		Session:  p.Session,
		MaxBytes: p.MaxBytes,
	})
	if perr != nil {
		return nil, nil, perr
	}
	return res.ToSchema(), nil, nil
}

func handleSessionsStart(ctx context.Context, call methodCall, raw json.RawMessage) (any, func(bool), error) {
	s := call.server
	p, err := decodeParams[schema.APISessionStartParams](raw)
	if err != nil {
		return nil, nil, err
	}
	if p.CPUs < 0 || p.Cols < 0 || p.Rows < 0 {
		return nil, nil, invalidParamsError("cpus, cols and rows must be zero or positive", "Omit those fields or pass positive integers.")
	}
	var memBytes int64
	var memSet bool
	if m := strings.TrimSpace(p.Memory); m != "" {
		n, perr := api.ParseSize(m)
		if perr != nil || n <= 0 {
			return nil, nil, invalidParamsError(fmt.Sprintf("invalid memory %q (expected a size such as 2G or 512M)", p.Memory), "Pass a positive size such as \"2G\" or \"512M\".")
		}
		memBytes = n
		memSet = true
	}

	var setupMode string
	if p.SetupScript != nil {
		if *p.SetupScript {
			setupMode = "run"
		} else {
			setupMode = "skip"
		}
	}

	agentKind := strings.TrimSpace(p.Agent)
	res, serr := s.engine.StartSessionResolved(ctx, p.Host, engine.StartSessionRequest{
		DialInteractive:  false,
		Interactive:      false,
		Downgrade:        false,
		RemoveWaitAttach: false,
		Agent:            agentKind,
		AgentExplicit:    agentKind != "",
		AgentArgs:        p.AgentArgs,
		Argv:             p.Argv,
		Dir:              p.Dir,
		DirExplicit:      strings.TrimSpace(p.Dir) != "",
		MakeFolder:       p.Mkdir,
		Name:             p.Name,
		Worktree:         p.Worktree,
		Base:             p.Base,
		Inline:           p.Inline,
		Task:             p.Task,
		RemoveOnExit:     p.RemoveOnExit,
		Wall:             p.Wall,
		Preset:           p.Preset,
		Profile:          p.Profile,
		Allow:            p.Allow,
		Deny:             p.Deny,
		Image:            p.Image,
		CPUs:             p.CPUs,
		CPUsSet:          p.CPUs > 0,
		Memory:           memBytes,
		MemorySet:        memSet,
		Secrets:          p.Secrets,
		SSHKeys:          p.SSHKeys,
		Setup:            setupMode,
		Terminal: engine.Terminal{
			Cols: p.Cols,
			Rows: p.Rows,
		},
	}, call.obs)
	if serr != nil {
		return nil, nil, serr
	}
	return engine.MapSession(res.Host.Name, *res.Session), nil, nil
}

type sessionSendWireParams struct {
	schema.APISessionSendParams
	Text *string `json:"text"`
}

func handleSessionsSend(ctx context.Context, call methodCall, raw json.RawMessage) (any, func(bool), error) {
	p, err := decodeParams[sessionSendWireParams](raw)
	if err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(p.Session) == "" {
		return nil, nil, invalidParamsError("session is required", "Pass a <host>/<id> address or session name in params.session.")
	}
	if p.Text == nil {
		return nil, nil, invalidParamsError("text is required", "Pass params.text as a string (use \"\" to send only Enter).")
	}
	var timeout time.Duration
	var timeoutSet bool
	if t := strings.TrimSpace(p.Timeout); t != "" {
		d, perr := time.ParseDuration(t)
		if perr != nil {
			return nil, nil, invalidParamsError(fmt.Sprintf("invalid timeout %q: %v", p.Timeout, perr), "Pass a Go duration such as \"30s\" or \"5m\".")
		}
		timeout = d
		timeoutSet = true
	}
	res, serr := call.server.engine.SendSession(ctx, engine.SendSessionRequest{
		Session:    p.Session,
		Text:       *p.Text,
		NoEnter:    p.NoEnter,
		Wait:       p.Wait,
		Timeout:    timeout,
		TimeoutSet: timeoutSet,
	})
	if serr != nil {
		return nil, nil, serr
	}
	return res.ToSchema(), nil, nil
}

func handleSessionsStop(ctx context.Context, call methodCall, raw json.RawMessage) (any, func(bool), error) {
	p, err := decodeParams[schema.APISessionAddressParams](raw)
	if err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(p.Session) == "" {
		return nil, nil, invalidParamsError("session is required", "Pass a <host>/<id> address or session name in params.session.")
	}
	res, serr := call.server.engine.StopSession(ctx, engine.StopSessionRequest{Session: p.Session})
	if serr != nil {
		return nil, nil, serr
	}
	return res.ToSchema(), nil, nil
}

func handleEventsWatch(ctx context.Context, call methodCall, raw json.RawMessage) (any, func(bool), error) {
	s := call.server
	p, err := decodeParams[schema.APIEventsWatchParams](raw)
	if err != nil {
		return nil, nil, err
	}
	if p.Limit < 0 {
		return nil, nil, invalidParamsError(fmt.Sprintf("limit must be zero or positive, not %d", p.Limit), "Omit limit or pass a positive event count.")
	}
	if p.Follow && !call.hasID {
		return nil, nil, invalidParamsError("events.watch with follow requires a request id", "Include a string or numeric JSON-RPC id so you receive the subscription_id.")
	}
	target, rerr := s.engine.ResolveWatchTarget(ctx, engine.WatchEventsRequest{
		Host:    p.Host,
		Session: p.Session,
		Follow:  p.Follow,
		Limit:   p.Limit,
	})
	if rerr != nil {
		return nil, nil, rerr
	}
	if !p.Follow {
		rawEvents, werr := s.engine.WatchEventsResolved(ctx, target, nil)
		if werr != nil {
			return nil, nil, werr
		}
		mapped := make([]schema.Event, len(rawEvents))
		for i, ev := range rawEvents {
			mapped[i] = engine.MapWatchEvent(ev)
		}
		return schema.APIEventsWatchResult{
			V:         schema.Version,
			Following: false,
			Events:    mapped,
		}, nil, nil
	}
	sub, serr := call.startSub(ctx, target)
	if serr != nil {
		return nil, nil, serr
	}
	return schema.APIEventsWatchResult{
		V:              schema.Version,
		Following:      true,
		SubscriptionID: sub.id,
	}, func(delivered bool) {
		if !delivered {
			s.stopSubscription(sub.id)
			return
		}
		close(sub.started)
	}, nil
}

func handleEventsUnwatch(_ context.Context, call methodCall, raw json.RawMessage) (any, func(bool), error) {
	p, err := decodeParams[schema.APIEventsUnwatchParams](raw)
	if err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(p.SubscriptionID) == "" {
		return nil, nil, invalidParamsError("subscription_id is required", "Pass the subscription_id returned by events.watch.")
	}
	stopped := call.server.stopSubscription(p.SubscriptionID)
	return schema.APIEventsUnwatchResult{
		V:              schema.Version,
		SubscriptionID: p.SubscriptionID,
		Stopped:        stopped,
	}, nil, nil
}
