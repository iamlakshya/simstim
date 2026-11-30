package engine

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

// DefaultPeekBytes and MaxPeekBytes bound the raw ring bytes fetched by
// Engine.PeekSession.
const (
	DefaultPeekBytes = 64 << 10
	MaxPeekBytes     = 256 << 10

	defaultOpTimeout   = 60 * time.Second
	defaultListTimeout = 20 * time.Second
	defaultPeekTimeout = 15 * time.Second
	policyListTimeout  = 3 * time.Second
)

type featureChecker interface {
	HasFeature(string) bool
}

type sessionPeeker interface {
	Peek(ctx context.Context, id string, n int) (data []byte, cols, rows int, err error)
}

type sessionSender interface {
	SendText(ctx context.Context, id, text string, enter bool) error
}

type sessionStopper interface {
	Stop(ctx context.Context, id string) (*client.StopResult, error)
}

type sessionPolicyLister interface {
	PolicyList(ctx context.Context, id string) (api.PolicySnapshot, error)
}

// ListSessionsRequest filters Engine.ListSessions to one saved host when Host
// is non-empty.
type ListSessionsRequest struct {
	Host string
}

// HostSessionsResult holds one host's listed sessions or reachability error.
type HostSessionsResult struct {
	Host     string
	Sessions []client.Session
	Error    string
}

// ListSessionsResult is returned by Engine.ListSessions.
type ListSessionsResult struct {
	Hosts []HostSessionsResult
}

// ToSchema projects r into the experimental schema.APISessionListResult shape.
func (r ListSessionsResult) ToSchema() schema.APISessionListResult {
	hosts := make([]schema.HostSessions, len(r.Hosts))
	for i, h := range r.Hosts {
		entries := make([]schema.SessionEntry, len(h.Sessions))
		for j, s := range h.Sessions {
			entries[j] = MapSessionEntry(s)
		}
		hosts[i] = schema.HostSessions{
			V:        schema.Version,
			Host:     h.Host,
			Sessions: entries,
			Error:    h.Error,
		}
	}
	return schema.APISessionListResult{V: schema.Version, Hosts: hosts}
}

// ShowSessionRequest names one session to describe without waking stopped hosts.
type ShowSessionRequest struct {
	Session string
}

// ShowSessionResult is returned by Engine.ShowSession.
type ShowSessionResult struct {
	Host    client.Host
	Session client.Session
	Policy  *api.PolicySnapshot
}

// ToSchema projects r into the stable schema.Session shape.
func (r ShowSessionResult) ToSchema() schema.Session {
	obj := MapSession(r.Host.Name, r.Session)
	if r.Policy != nil {
		mapped := MapPolicySnapshot(*r.Policy)
		obj.Policy = &mapped
	}
	return obj
}

// PeekSessionRequest names one session whose last screen should be read.
type PeekSessionRequest struct {
	Session  string
	MaxBytes int
}

// PeekSessionResult is returned by Engine.PeekSession. Screen lines are always
// untrusted output written by the session or agent.
type PeekSessionResult struct {
	Host      client.Host
	Session   client.Session
	Cols      int
	Rows      int
	Lines     []string
	Untrusted bool
}

// ToSchema projects r into the experimental schema.APISessionPeekResult shape.
func (r PeekSessionResult) ToSchema() schema.APISessionPeekResult {
	lines := r.Lines
	if lines == nil {
		lines = []string{}
	}
	return schema.APISessionPeekResult{
		V:         schema.Version,
		Address:   r.Host.Name + "/" + r.Session.ID,
		Host:      r.Host.Name,
		ID:        r.Session.ID,
		Name:      r.Session.Name,
		Cols:      r.Cols,
		Rows:      r.Rows,
		Lines:     lines,
		Untrusted: true,
	}
}

// SendSessionRequest types text into a running session without attaching.
type SendSessionRequest struct {
	Session    string
	Text       string
	NoEnter    bool
	Wait       string
	Timeout    time.Duration
	TimeoutSet bool
}

// SendSessionResult is returned by Engine.SendSession.
type SendSessionResult struct {
	Host    client.Host
	Session client.Session
}

// ToSchema projects r into the stable schema.Session shape.
func (r SendSessionResult) ToSchema() schema.Session {
	return MapSession(r.Host.Name, r.Session)
}

// StopSessionRequest stops one session while keeping its files and history.
type StopSessionRequest struct {
	Session string
}

// StopSessionResult is returned by Engine.StopSession.
type StopSessionResult struct {
	Host   client.Host
	Result client.StopResult
}

// ToSchema projects r into the stable schema.Session shape.
func (r StopSessionResult) ToSchema() schema.Session {
	obj := MapSession(r.Host.Name, r.Result.Session)
	if len(r.Result.Sessions) > 1 {
		list := make([]schema.SessionItem, 0, len(r.Result.Sessions))
		for _, ss := range r.Result.Sessions {
			list = append(list, MapSessionItem(r.Host.Name, ss))
		}
		obj.Sessions = list
	}
	return obj
}

// ListHosts loads all saved hosts from the Engine's Store.
func (e *Engine) ListHosts(_ context.Context) ([]client.Host, error) {
	hosts, err := e.store.LoadHosts()
	if err != nil {
		return nil, FromError(err)
	}
	if hosts == nil {
		hosts = []client.Host{}
	}
	return hosts, nil
}

// MapHostList projects a slice of hosts into schema.APIHostListResult.
func MapHostList(hosts []client.Host) schema.APIHostListResult {
	out := make([]schema.Host, len(hosts))
	for i, h := range hosts {
		out[i] = MapHost(h)
	}
	return schema.APIHostListResult{V: schema.Version, Hosts: out}
}

// ListSessions lists sessions on one named host or across all saved hosts
// without waking stopped hosts.
func (e *Engine) ListSessions(ctx context.Context, req ListSessionsRequest) (ListSessionsResult, error) {
	hosts, err := e.resolveListHosts(req.Host)
	if err != nil {
		return ListSessionsResult{}, err
	}
	if len(hosts) == 0 {
		return ListSessionsResult{Hosts: []HostSessionsResult{}}, nil
	}
	results := make([]HostSessionsResult, len(hosts))
	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Add(1)
		go func(idx int, host client.Host) {
			defer wg.Done()
			results[idx] = e.listHostSessions(ctx, host)
		}(i, h)
	}
	wg.Wait()
	return ListSessionsResult{Hosts: results}, nil
}

func (e *Engine) resolveListHosts(hostName string) ([]client.Host, error) {
	if name := strings.TrimSpace(hostName); name != "" {
		h, err := e.store.FindHost(name)
		if err != nil {
			return nil, FromError(err)
		}
		return []client.Host{h}, nil
	}
	hosts, err := e.store.LoadHosts()
	if err != nil {
		return nil, FromError(err)
	}
	return hosts, nil
}

func (e *Engine) listHostSessions(ctx context.Context, h client.Host) HostSessionsResult {
	hctx, cancel := context.WithTimeout(client.WithoutWake(ctx), defaultListTimeout)
	defer cancel()
	conn, err := e.dialSession(hctx, h, false)
	if err != nil {
		return HostSessionsResult{Host: h.Name, Error: FromError(err).Message}
	}
	defer conn.Close()
	lister, ok := conn.(sessionLister)
	if !ok {
		return HostSessionsResult{Host: h.Name, Error: "host connection does not support listing sessions"}
	}
	list, err := lister.Sessions(hctx)
	if err != nil {
		return HostSessionsResult{Host: h.Name, Error: FromError(err).Message}
	}
	if list == nil {
		list = []client.Session{}
	}
	return HostSessionsResult{Host: h.Name, Sessions: list}
}

// ShowSession resolves and describes one session without waking a stopped host.
func (e *Engine) ShowSession(ctx context.Context, req ShowSessionRequest) (ShowSessionResult, error) {
	opened, err := e.openSession(ctx, req.Session, false)
	if err != nil {
		return ShowSessionResult{}, err
	}
	defer opened.conn.Close()

	var snap *api.PolicySnapshot
	if api.IsWalled(opened.session.Wall) && !client.Ended(opened.session) {
		if pl, ok := opened.conn.(sessionPolicyLister); ok && hasFeature(opened.conn, api.FeaturePolicy) {
			pctx, cancel := context.WithTimeout(ctx, policyListTimeout)
			got, perr := pl.PolicyList(pctx, opened.session.ID)
			cancel()
			if perr == nil {
				snap = &got
			}
		}
	}
	return ShowSessionResult{Host: opened.host, Session: opened.session, Policy: snap}, nil
}

// PeekSession reads a session's last screen as plain text without waking a
// stopped host. The returned lines are always marked untrusted.
func (e *Engine) PeekSession(ctx context.Context, req PeekSessionRequest) (PeekSessionResult, error) {
	if req.MaxBytes < 0 {
		return PeekSessionResult{}, &Error{
			Code:    "bad_value",
			Kind:    client.KindUsage,
			Message: fmt.Sprintf("max_bytes must be zero or positive, not %d", req.MaxBytes),
			Try:     Try{Text: fmt.Sprintf("Omit max_bytes for the %d-byte default or pass a positive integer.", DefaultPeekBytes)},
		}
	}
	n := req.MaxBytes
	if n == 0 {
		n = DefaultPeekBytes
	}
	if n > MaxPeekBytes {
		n = MaxPeekBytes
	}

	opened, err := e.openSession(ctx, req.Session, false)
	if err != nil {
		return PeekSessionResult{}, err
	}
	defer opened.conn.Close()

	if !hasFeature(opened.conn, "peek") {
		return PeekSessionResult{}, &Error{
			Code:    "helper_old",
			Kind:    client.KindFailed,
			Message: "the helper on " + opened.host.Name + " is too old to read a session's screen",
			Try:     Try{Action: "host upgrade", Args: []string{client.ShellQuote(opened.host.Name)}},
		}
	}
	peeker, ok := opened.conn.(sessionPeeker)
	if !ok {
		return PeekSessionResult{}, &Error{
			Code:    "unsupported",
			Kind:    client.KindFailed,
			Message: "host connection does not support peeking screens",
			Try:     Try{Text: "Run against a live host helper connection."},
		}
	}
	pctx, cancel := context.WithTimeout(ctx, defaultPeekTimeout)
	defer cancel()
	data, cols, rows, err := peeker.Peek(pctx, opened.session.ID, n)
	if err != nil {
		return PeekSessionResult{}, FromError(err)
	}
	lines := e.renderPlainScreen(data, cols, rows)
	return PeekSessionResult{
		Host:      opened.host,
		Session:   opened.session,
		Cols:      cols,
		Rows:      rows,
		Lines:     lines,
		Untrusted: true,
	}, nil
}

// SendSession types text into a running session without attaching, optionally
// pressing Enter and waiting until the session reaches a target state.
func (e *Engine) SendSession(ctx context.Context, req SendSessionRequest) (SendSessionResult, error) {
	var target string
	if strings.TrimSpace(req.Wait) != "" {
		var err error
		target, err = client.ParseWaitTarget(req.Wait, "wait")
		if err != nil {
			return SendSessionResult{}, FromError(err)
		}
		if req.Timeout < 0 {
			return SendSessionResult{}, &Error{
				Code:    "bad_value",
				Kind:    client.KindUsage,
				Message: fmt.Sprintf("timeout must be zero or positive, not %s", req.Timeout),
				Try:     Try{Text: "Pass a duration such as 5m or 0s for no limit."},
			}
		}
	} else if req.TimeoutSet {
		return SendSessionResult{}, &Error{
			Code:    "missing_flag",
			Kind:    client.KindUsage,
			Message: "timeout needs wait",
			Try:     Try{Text: "Pass wait (idle, needs_input, ended or running) alongside timeout."},
		}
	}

	opened, err := e.openSession(ctx, req.Session, true)
	if err != nil {
		return SendSessionResult{}, err
	}
	defer opened.conn.Close()

	sender, ok := opened.conn.(sessionSender)
	if !ok {
		return SendSessionResult{}, &Error{
			Code:    "unsupported",
			Kind:    client.KindFailed,
			Message: "host connection does not support sending text",
			Try:     Try{Text: "Run against a live host helper connection."},
		}
	}
	if target == "" {
		sctx, cancel := context.WithTimeout(ctx, defaultOpTimeout)
		defer cancel()
		if err := sender.SendText(sctx, opened.session.ID, req.Text, !req.NoEnter); err != nil {
			return SendSessionResult{}, FromError(err)
		}
		return SendSessionResult{Host: opened.host, Session: opened.session}, nil
	}
	cc := clientConnOf(opened.conn)
	if cc == nil {
		return SendSessionResult{}, &Error{
			Code:    "unsupported",
			Kind:    client.KindFailed,
			Message: "send with wait requires a live host connection",
			Try:     Try{Text: "Omit wait or connect to a live host helper."},
		}
	}
	timeout := req.Timeout
	if !req.TimeoutSet {
		timeout = client.DefaultWaitTimeout
	}
	sessCopy := opened.session
	reached, err := client.WaitSession(e.clientCtx(ctx), opened.host, cc, opened.session.ID, client.WaitOptions{
		Target:    target,
		Timeout:   timeout,
		AfterSend: true,
		Initial:   &sessCopy,
		BeforeWait: func(bctx context.Context) error {
			return sender.SendText(bctx, opened.session.ID, req.Text, !req.NoEnter)
		},
	})
	if err != nil {
		return SendSessionResult{}, FromError(err)
	}
	return SendSessionResult{Host: opened.host, Session: reached}, nil
}

// StopSession stops one session on its host while keeping its files and history.
func (e *Engine) StopSession(ctx context.Context, req StopSessionRequest) (StopSessionResult, error) {
	opened, err := e.openSession(ctx, req.Session, true)
	if err != nil {
		return StopSessionResult{}, err
	}
	defer opened.conn.Close()

	stopper, ok := opened.conn.(sessionStopper)
	if !ok {
		return StopSessionResult{}, &Error{
			Code:    "unsupported",
			Kind:    client.KindFailed,
			Message: "host connection does not support stopping sessions",
			Try:     Try{Text: "Run against a live host helper connection."},
		}
	}
	sctx, cancel := context.WithTimeout(ctx, defaultOpTimeout)
	defer cancel()
	res, err := stopper.Stop(sctx, opened.session.ID)
	if err != nil {
		return StopSessionResult{}, FromError(err)
	}
	return StopSessionResult{Host: opened.host, Result: *res}, nil
}
