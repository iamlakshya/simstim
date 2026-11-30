package sdk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/schema"
)

// RemoveHostOptions configures Client.RemoveHost (`hosts.remove`).
type RemoveHostOptions struct {
	Host         string
	Destroy      bool
	Purge        bool
	Force        bool
	Confirm      string
	DeleteLogins bool
	RootStep     string
	OnProgress   func(schema.APIProgressNotification)
}

// ListSessionsOptions configures Client.ListSessions (`sessions.list`).
type ListSessionsOptions struct {
	Host string
}

// ShowSessionOptions configures Client.ShowSession (`sessions.show`).
type ShowSessionOptions struct {
	Session string
}

// PeekSessionOptions configures Client.PeekSession (`sessions.peek`).
type PeekSessionOptions struct {
	Session  string
	MaxBytes int
}

// StartSessionOptions configures Client.StartSession (`sessions.start`).
// Sessions always start detached and never weaken a host's wall floor or expose
// bound secrets inside the sandbox.
type StartSessionOptions struct {
	Host         string
	Agent        string
	AgentArgs    []string
	Argv         []string
	Dir          string
	Mkdir        bool
	Name         string
	Worktree     bool
	Base         string
	Inline       bool
	Task         string
	RemoveOnExit bool
	Wall         string
	Preset       string
	Profile      string
	Allow        []string
	Deny         []string
	Image        string
	CPUs         int
	Memory       string
	Secrets      []string
	SSHKeys      []string
	SetupScript  *bool
	Cols         int
	Rows         int
	OnProgress   func(schema.APIProgressNotification)
}

// SendSessionOptions configures Client.SendSession (`sessions.send`).
type SendSessionOptions struct {
	Session string
	Text    string
	NoEnter bool
	Wait    string
	Timeout string
}

// StopSessionOptions configures Client.StopSession (`sessions.stop`).
type StopSessionOptions struct {
	Session string
}

// ListEventsOptions configures Client.ListEvents (`events.watch` with
// follow=false).
type ListEventsOptions struct {
	Host    string
	Session string
	Limit   int
}

// WatchEventsOptions configures Client.WatchEvents (`events.watch` with
// follow=true).
type WatchEventsOptions struct {
	Host       string
	Session    string
	Limit      int
	BufferSize int
}

// UnwatchEventsOptions configures Client.UnwatchEvents (`events.unwatch`).
type UnwatchEventsOptions struct {
	SubscriptionID string
}

// Discover calls `api.discover` and returns the server's version, capability
// level, supported methods and schema versions. The result is cached for
// HasMethod.
func (c *Client) Discover(ctx context.Context) (schema.APIDiscoverResult, error) {
	var res schema.APIDiscoverResult
	if err := c.call(ctx, "api.discover", nil, nil, nil, &res); err != nil {
		return schema.APIDiscoverResult{}, err
	}
	cp := res
	cp.Methods = slices.Clone(res.Methods)
	c.discMu.Lock()
	c.discovered = &cp
	c.discMu.Unlock()
	return res, nil
}

// HasMethod reports whether the connected `api --stdio` server advertises
// method (for example "sessions.start"). Callers should check for the method
// they need rather than comparing version strings.
func (c *Client) HasMethod(ctx context.Context, method string) (bool, error) {
	if c == nil {
		return false, ErrClosed
	}
	target := strings.TrimSpace(method)
	if target == "" {
		return false, nil
	}
	c.discMu.Lock()
	disc := c.discovered
	c.discMu.Unlock()
	if disc == nil {
		res, err := c.Discover(ctx)
		if err != nil {
			return false, err
		}
		disc = &res
	}
	for _, m := range disc.Methods {
		if m.Name == target {
			return true, nil
		}
	}
	return false, nil
}

// ListHosts calls `hosts.list` and returns saved hosts without waking stopped
// machines.
func (c *Client) ListHosts(ctx context.Context) (schema.APIHostListResult, error) {
	var res schema.APIHostListResult
	if err := c.call(ctx, "hosts.list", nil, nil, nil, &res); err != nil {
		return schema.APIHostListResult{}, err
	}
	return res, nil
}

// RemoveHost calls `hosts.remove` to forget a saved host, destroy its created
// machine or purge it under the host lock. When Destroy or Purge is true and
// Confirm does not match Host, the server returns an *RPCError for which
// IsNeedsAnswer() is true.
func (c *Client) RemoveHost(ctx context.Context, opts RemoveHostOptions) (schema.HostRmResult, error) {
	params := schema.APIHostRemoveParams{
		Host:         opts.Host,
		Destroy:      opts.Destroy,
		Purge:        opts.Purge,
		Force:        opts.Force,
		Confirm:      opts.Confirm,
		DeleteLogins: opts.DeleteLogins,
		RootStep:     opts.RootStep,
	}
	var res schema.HostRmResult
	if err := c.call(ctx, "hosts.remove", params, opts.OnProgress, nil, &res); err != nil {
		return schema.HostRmResult{}, err
	}
	return res, nil
}

// ListSessions calls `sessions.list` without waking stopped hosts.
func (c *Client) ListSessions(ctx context.Context, opts ListSessionsOptions) (schema.APISessionListResult, error) {
	params := schema.APISessionListParams{Host: opts.Host}
	var res schema.APISessionListResult
	if err := c.call(ctx, "sessions.list", params, nil, nil, &res); err != nil {
		return schema.APISessionListResult{}, err
	}
	return res, nil
}

// ShowSession calls `sessions.show` for one session without waking stopped
// hosts.
func (c *Client) ShowSession(ctx context.Context, opts ShowSessionOptions) (schema.Session, error) {
	params := schema.APISessionAddressParams{Session: opts.Session}
	var res schema.Session
	if err := c.call(ctx, "sessions.show", params, nil, nil, &res); err != nil {
		return schema.Session{}, err
	}
	return res, nil
}

// PeekSession calls `sessions.peek` and returns a plain-text snapshot of the
// session's last screen (always marked Untrusted: true).
func (c *Client) PeekSession(ctx context.Context, opts PeekSessionOptions) (schema.APISessionPeekResult, error) {
	params := schema.APISessionPeekParams{
		Session:  opts.Session,
		MaxBytes: opts.MaxBytes,
	}
	var res schema.APISessionPeekResult
	if err := c.call(ctx, "sessions.peek", params, nil, nil, &res); err != nil {
		return schema.APISessionPeekResult{}, err
	}
	return res, nil
}

// StartSession calls `sessions.start` to launch a detached session through the
// shared engine.
func (c *Client) StartSession(ctx context.Context, opts StartSessionOptions) (schema.Session, error) {
	params := schema.APISessionStartParams{
		Host:         opts.Host,
		Agent:        opts.Agent,
		AgentArgs:    opts.AgentArgs,
		Argv:         opts.Argv,
		Dir:          opts.Dir,
		Mkdir:        opts.Mkdir,
		Name:         opts.Name,
		Worktree:     opts.Worktree,
		Base:         opts.Base,
		Inline:       opts.Inline,
		Task:         opts.Task,
		RemoveOnExit: opts.RemoveOnExit,
		Wall:         opts.Wall,
		Preset:       opts.Preset,
		Profile:      opts.Profile,
		Allow:        opts.Allow,
		Deny:         opts.Deny,
		Image:        opts.Image,
		CPUs:         opts.CPUs,
		Memory:       opts.Memory,
		Secrets:      opts.Secrets,
		SSHKeys:      opts.SSHKeys,
		SetupScript:  opts.SetupScript,
		Cols:         opts.Cols,
		Rows:         opts.Rows,
	}
	var res schema.Session
	if err := c.call(ctx, "sessions.start", params, opts.OnProgress, nil, &res); err != nil {
		return schema.Session{}, err
	}
	return res, nil
}

// SendSession calls `sessions.send` to type text into a running session without
// attaching, optionally waiting for a target session state.
func (c *Client) SendSession(ctx context.Context, opts SendSessionOptions) (schema.Session, error) {
	params := schema.APISessionSendParams{
		Session: opts.Session,
		Text:    opts.Text,
		NoEnter: opts.NoEnter,
		Wait:    opts.Wait,
		Timeout: opts.Timeout,
	}
	var res schema.Session
	if err := c.call(ctx, "sessions.send", params, nil, nil, &res); err != nil {
		return schema.Session{}, err
	}
	return res, nil
}

// StopSession calls `sessions.stop` to stop a session while keeping its files,
// worktree and conversation for later resume.
func (c *Client) StopSession(ctx context.Context, opts StopSessionOptions) (schema.Session, error) {
	params := schema.APISessionAddressParams{Session: opts.Session}
	var res schema.Session
	if err := c.call(ctx, "sessions.stop", params, nil, nil, &res); err != nil {
		return schema.Session{}, err
	}
	return res, nil
}

// ListEvents calls `events.watch` with follow=false and returns a snapshot of
// recent events ordered by time.
func (c *Client) ListEvents(ctx context.Context, opts ListEventsOptions) (schema.APIEventsWatchResult, error) {
	params := schema.APIEventsWatchParams{
		Host:    opts.Host,
		Session: opts.Session,
		Follow:  false,
		Limit:   opts.Limit,
	}
	var res schema.APIEventsWatchResult
	if err := c.call(ctx, "events.watch", params, nil, nil, &res); err != nil {
		return schema.APIEventsWatchResult{}, err
	}
	return res, nil
}

// WatchEvents calls `events.watch` with follow=true and returns a live
// EventStream receiving `events.event` notifications until stream.Close or
// Client.Close is called.
func (c *Client) WatchEvents(ctx context.Context, opts WatchEventsOptions) (*EventStream, error) {
	if c == nil {
		return nil, ErrClosed
	}
	if opts.BufferSize < 0 {
		return nil, fmt.Errorf("sdk: BufferSize must be zero or positive, not %d. Try: omit BufferSize or pass a positive event count", opts.BufferSize)
	}
	stream := newEventStream(c, opts.BufferSize)
	params := schema.APIEventsWatchParams{
		Host:    opts.Host,
		Session: opts.Session,
		Follow:  true,
		Limit:   opts.Limit,
	}
	var res schema.APIEventsWatchResult
	// Register the subscription inside readLoop before the next stdout line is
	// read so events emitted immediately after the watch response cannot be lost.
	onResult := func(raw json.RawMessage) {
		var watchRes schema.APIEventsWatchResult
		if err := json.Unmarshal(raw, &watchRes); err == nil && watchRes.Following && watchRes.SubscriptionID != "" {
			c.registerSubscription(watchRes.SubscriptionID, stream)
		}
	}
	if err := c.call(ctx, "events.watch", params, nil, onResult, &res); err != nil {
		if subID := stream.SubscriptionID(); subID != "" {
			c.removeSubscription(subID)
			stream.terminate(err)
			if !c.isClosed() {
				unwatchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
				_, _ = c.UnwatchEvents(unwatchCtx, UnwatchEventsOptions{SubscriptionID: subID})
				cancel()
			}
		} else {
			stream.terminate(err)
		}
		return nil, err
	}
	if !res.Following || res.SubscriptionID == "" {
		stream.terminate(nil)
		return nil, errors.New("sdk: events.watch did not open a live subscription. Try: check server capabilities with Discover")
	}
	return stream, nil
}

// UnwatchEvents calls `events.unwatch` to cancel an active subscription by ID.
func (c *Client) UnwatchEvents(ctx context.Context, opts UnwatchEventsOptions) (schema.APIEventsUnwatchResult, error) {
	params := schema.APIEventsUnwatchParams{SubscriptionID: opts.SubscriptionID}
	var res schema.APIEventsUnwatchResult
	if err := c.call(ctx, "events.unwatch", params, nil, nil, &res); err != nil {
		return schema.APIEventsUnwatchResult{}, err
	}
	return res, nil
}
