package egress

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
)

// Client is the supervisor's handle to a running egress process over one end
// of their socket pair. It sends init and live policy updates on ctl, receives
// audit and hold-state events, and opens egress and dns streams for guest flows.
type Client struct {
	sess      *link.Session
	ctl       *link.Stream
	writer    *proto.Writer
	audit     AuditSink
	caCertPEM string

	nextID   atomic.Uint64
	mu       sync.Mutex
	holdSink HoldSink
	pending  map[uint64]chan proto.Response
	closed   bool
	readErr  error
	done     chan struct{}
}

// NewClient attaches to conn (the supervisor's end of the egress socket pair),
// opens the ctl stream, runs the init handshake, and starts dispatching audit
// events to auditSink.
func NewClient(ctx context.Context, conn net.Conn, args StartArgs, auditSink AuditSink) (*Client, error) {
	sess := link.New(conn, link.Supervisor, link.Options{Opener: EgressOpener()})
	ctl, err := sess.Open(ctx, link.KindCtl, nil)
	if err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("egress client: open ctl stream: %w. Try: verify the egress process started", err)
	}
	c := &Client{
		sess:    sess,
		ctl:     ctl,
		writer:  proto.NewWriter(ctl),
		audit:   auditSink,
		pending: map[uint64]chan proto.Response{},
		done:    make(chan struct{}),
	}
	go c.readLoop(bufio.NewReader(ctl))

	feedData := args.FeedData
	args.FeedData = nil
	for off := 0; off < len(feedData); off += egressFeedChunkBytes {
		end := min(off+egressFeedChunkBytes, len(feedData))
		if _, err := c.call(ctx, "feed.chunk", FeedChunkArgs{Data: feedData[off:end]}); err != nil {
			_ = c.Close()
			return nil, err
		}
	}

	raw, err := c.call(ctx, "init", args)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	if len(raw) > 0 {
		var res InitResult
		if err := json.Unmarshal(raw, &res); err != nil {
			_ = c.Close()
			return nil, fmt.Errorf("egress client: decode init result: %w. Try: restart the session or upgrade the host helper", err)
		}
		c.caCertPEM = res.CACertPEM
	}
	return c, nil
}

// CACertPEM returns the session's public CA certificate PEM received at init.
// It never contains private key material.
func (c *Client) CACertPEM() string {
	if c == nil {
		return ""
	}
	return c.caCertPEM
}

// SetHoldSink registers a callback for held-request state transitions emitted
// by the egress process on ctl.
func (c *Client) SetHoldSink(fn HoldSink) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.holdSink = fn
	c.mu.Unlock()
}

func (c *Client) readLoop(r *bufio.Reader) {
	defer close(c.done)
	for {
		frame, err := proto.Read(r)
		if err != nil {
			c.failPending(err)
			return
		}
		switch frame.Type {
		case proto.TResponse:
			if err := c.handleResponse(frame.Payload); err != nil {
				c.failPending(err)
				return
			}
		case proto.TEvent:
			c.handleEvent(frame.Payload)
		default:
		}
	}
}

func (c *Client) handleResponse(payload []byte) error {
	var resp proto.Response
	if err := json.Unmarshal(payload, &resp); err != nil {
		return fmt.Errorf("egress client: decode ctl response: %w. Try: restart the session or upgrade the host helper", err)
	}
	c.mu.Lock()
	ch, ok := c.pending[resp.ID]
	if ok {
		delete(c.pending, resp.ID)
	}
	c.mu.Unlock()
	if ok {
		ch <- resp
	}
	return nil
}

func (c *Client) handleEvent(payload []byte) {
	var kindHdr struct {
		Kind string `json:"kind"`
	}
	if json.Unmarshal(payload, &kindHdr) == nil && kindHdr.Kind == "hold_state" {
		c.mu.Lock()
		hs := c.holdSink
		c.mu.Unlock()
		if hs != nil {
			var ev HoldStateEvent
			if json.Unmarshal(payload, &ev) == nil {
				hs(ev)
			}
		}
		return
	}
	if c.audit == nil {
		return
	}
	var ev AuditEvent
	if err := json.Unmarshal(payload, &ev); err == nil {
		c.audit(ev)
	}
}

func (c *Client) failPending(err error) {
	c.mu.Lock()
	c.closed = true
	c.readErr = err
	for id, ch := range c.pending {
		delete(c.pending, id)
		close(ch)
	}
	c.mu.Unlock()
}

func (c *Client) call(ctx context.Context, op string, args any) (json.RawMessage, error) {
	var raw json.RawMessage
	if args != nil {
		b, err := json.Marshal(args)
		if err != nil {
			return nil, fmt.Errorf("egress client: marshal %s args: %w", op, err)
		}
		raw = b
	}
	id := c.nextID.Add(1)
	ch := make(chan proto.Response, 1)
	c.mu.Lock()
	if c.closed {
		err := c.readErr
		c.mu.Unlock()
		return nil, fmt.Errorf("egress client: %s after egress stopped: %w. Try: restart the session", op, err)
	}
	c.pending[id] = ch
	c.mu.Unlock()

	if err := c.writer.WriteJSONCtx(ctx, proto.TRequest, proto.Request{ID: id, Op: op, Args: raw}); err != nil {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return nil, fmt.Errorf("egress client: send %s: %w. Try: check that the egress process is running", op, err)
	}

	select {
	case resp, ok := <-ch:
		if !ok {
			c.mu.Lock()
			readErr := c.readErr
			c.mu.Unlock()
			if readErr != nil {
				if strings.Contains(readErr.Error(), "Try:") {
					return nil, fmt.Errorf("egress client: %s: %w", op, readErr)
				}
				return nil, fmt.Errorf("egress client: %s: %w. Try: check the session log", op, readErr)
			}
			return nil, errors.New("egress client: egress process closed before answering. Try: check the session log")
		}
		if !resp.OK {
			if resp.Error != nil {
				return nil, resp.Error
			}
			return nil, fmt.Errorf("egress client: %s failed. Try: check the session policy", op)
		}
		return resp.Result, nil
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return nil, ctx.Err()
	}
}

// Allow adds a live allow rule on the running egress process.
func (c *Client) Allow(ctx context.Context, target string) error {
	_, err := c.call(ctx, "policy.allow", TargetArgs{Target: target})
	return err
}

// AllowWithSnapshot adds a live allow rule (or --once rule when once is true)
// and returns the resulting PolicySnapshot.
func (c *Client) AllowWithSnapshot(ctx context.Context, target string, once bool, count int) (api.PolicySnapshot, error) {
	return c.AllowWithOptions(ctx, TargetArgs{Target: target, Once: once, Count: count})
}

// AllowWithOptions adds a live allow rule (permanent, --once, or --for via
// ExpiresAt) and returns the resulting PolicySnapshot.
func (c *Client) AllowWithOptions(ctx context.Context, args TargetArgs) (api.PolicySnapshot, error) {
	raw, err := c.call(ctx, "policy.allow", args)
	if err != nil {
		return api.PolicySnapshot{}, err
	}
	return decodePolicySnapshot(raw)
}

// Deny adds a live deny rule on the running egress process.
func (c *Client) Deny(ctx context.Context, target string) error {
	_, err := c.call(ctx, "policy.deny", TargetArgs{Target: target})
	return err
}

// DenyWithSnapshot adds a live deny rule and returns the resulting PolicySnapshot.
func (c *Client) DenyWithSnapshot(ctx context.Context, target string) (api.PolicySnapshot, error) {
	raw, err := c.call(ctx, "policy.deny", TargetArgs{Target: target})
	if err != nil {
		return api.PolicySnapshot{}, err
	}
	return decodePolicySnapshot(raw)
}

// AllowPush adds a live push grant for one repository on the running egress
// process.
func (c *Client) AllowPush(ctx context.Context, repo string) error {
	_, err := c.AllowPushWithSnapshot(ctx, repo)
	return err
}

// AllowPushWithSnapshot adds a live push grant for one repository and returns
// the resulting PolicySnapshot.
func (c *Client) AllowPushWithSnapshot(ctx context.Context, repo string) (api.PolicySnapshot, error) {
	raw, err := c.call(ctx, "policy.allow_push", TargetArgs{Target: repo})
	if err != nil {
		return api.PolicySnapshot{}, err
	}
	return decodePolicySnapshot(raw)
}

// DenyPush removes a live push grant for one repository on the running egress
// process.
func (c *Client) DenyPush(ctx context.Context, repo string) error {
	_, err := c.DenyPushWithSnapshot(ctx, repo)
	return err
}

// DenyPushWithSnapshot removes a live push grant for one repository and
// returns the resulting PolicySnapshot.
func (c *Client) DenyPushWithSnapshot(ctx context.Context, repo string) (api.PolicySnapshot, error) {
	raw, err := c.call(ctx, "policy.deny_push", TargetArgs{Target: repo})
	if err != nil {
		return api.PolicySnapshot{}, err
	}
	return decodePolicySnapshot(raw)
}

// RemoveRule removes a removable session rule by ID or target string.
func (c *Client) RemoveRule(ctx context.Context, idOrTarget string) (api.PolicySnapshot, error) {
	raw, err := c.call(ctx, "policy.rm", TargetArgs{Target: idOrTarget})
	if err != nil {
		return api.PolicySnapshot{}, err
	}
	return decodePolicySnapshot(raw)
}

// PolicySnapshot returns the session's active rules and currently open held requests.
func (c *Client) PolicySnapshot(ctx context.Context) (api.PolicySnapshot, error) {
	raw, err := c.call(ctx, "policy.ls", nil)
	if err != nil {
		return api.PolicySnapshot{}, err
	}
	return decodePolicySnapshot(raw)
}

// PolicyCheck asks the running egress process to evaluate a policy target
// against its live policy and the host's own network interface addresses.
func (c *Client) PolicyCheck(ctx context.Context, args api.PolicyCheckArgs) (api.PolicyDecision, error) {
	raw, err := c.call(ctx, "policy.check", args)
	if err != nil {
		return api.PolicyDecision{}, err
	}
	var dec api.PolicyDecision
	if err := json.Unmarshal(raw, &dec); err != nil {
		return api.PolicyDecision{}, fmt.Errorf("egress client: decode policy check: %w", err)
	}
	return dec, nil
}

// AnswerHold resolves an open held request by opaque ID with action ("once",
// "session" or "deny").
func (c *Client) AnswerHold(ctx context.Context, holdID, action string) (api.PolicySnapshot, error) {
	raw, err := c.call(ctx, "hold.answer", HoldAnswerArgs{HoldID: holdID, Action: action})
	if err != nil {
		return api.PolicySnapshot{}, err
	}
	return decodePolicySnapshot(raw)
}

// RefuseHold refuses one held request by its opaque ID.
func (c *Client) RefuseHold(ctx context.Context, holdID string) (api.PolicySnapshot, error) {
	raw, err := c.call(ctx, "policy.refuse", HoldAnswerArgs{HoldID: holdID})
	if err != nil {
		return api.PolicySnapshot{}, err
	}
	return decodePolicySnapshot(raw)
}

func decodePolicySnapshot(raw json.RawMessage) (api.PolicySnapshot, error) {
	var snap api.PolicySnapshot
	if len(raw) == 0 {
		return snap, nil
	}
	if err := json.Unmarshal(raw, &snap); err != nil {
		return api.PolicySnapshot{}, fmt.Errorf("egress client: decode policy snapshot: %w", err)
	}
	return snap, nil
}

// Reload replaces the policy TOML on the running egress process atomically.
func (c *Client) Reload(ctx context.Context, policyTOML string) error {
	_, err := c.call(ctx, "policy.reload", ReloadArgs{PolicyTOML: policyTOML})
	return err
}

// AllowTools grants model API tool names (such as web_fetch or mcp) for host
// on the running egress process.
func (c *Client) AllowTools(ctx context.Context, host string, tools []string) error {
	_, err := c.AllowToolsWithSnapshot(ctx, host, tools)
	return err
}

// AllowToolsWithSnapshot grants model API tool names for host and returns the
// resulting PolicySnapshot.
func (c *Client) AllowToolsWithSnapshot(ctx context.Context, host string, tools []string) (api.PolicySnapshot, error) {
	raw, err := c.call(ctx, "policy.allow_tools", AllowToolsArgs{Host: host, Tools: tools})
	if err != nil {
		return api.PolicySnapshot{}, err
	}
	return decodePolicySnapshot(raw)
}

// ArmSecrets installs or updates bound credentials in the egress process's
// memory (decision 0032).
func (c *Client) ArmSecrets(ctx context.Context, creds []BoundCredential) error {
	_, err := c.call(ctx, "secrets.arm", ArmSecretsArgs{Secrets: creds})
	return err
}

// ArmJudgeKey installs or replaces the classifier model judge's secret key in
// the egress process's memory only (decision 0032).
func (c *Client) ArmJudgeKey(ctx context.Context, name string, value api.Secret) error {
	_, err := c.call(ctx, "judge.arm_key", JudgeKeyArgs{Name: name, Value: value})
	return err
}

// ArmDecoys installs or replaces the active decoy tripwires in the egress
// process's memory only (isolation spec 21.7).
func (c *Client) ArmDecoys(ctx context.Context, decoys []DecoyTripwire) error {
	_, err := c.call(ctx, "decoys.arm", ArmDecoysArgs{Decoys: decoys})
	return err
}

// Usage queries the running egress process for cumulative model token usage.
func (c *Client) Usage(ctx context.Context) (UsageSummary, error) {
	raw, err := c.call(ctx, "usage", nil)
	if err != nil {
		return UsageSummary{}, err
	}
	var res UsageSummary
	if err := json.Unmarshal(raw, &res); err != nil {
		return UsageSummary{}, fmt.Errorf("egress client: decode usage: %w", err)
	}
	return res, nil
}

// Status queries the running egress process for its status and dumpable flag.
func (c *Client) Status(ctx context.Context) (StatusResult, error) {
	raw, err := c.call(ctx, "status", nil)
	if err != nil {
		return StatusResult{}, err
	}
	var res StatusResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return StatusResult{}, fmt.Errorf("egress client: decode status: %w", err)
	}
	return res, nil
}

// Sentinels queries the running egress process for active opaque sentinel
// tokens (never real secret values) so image save can scan for leaked sentinels
// (isolation spec 21.3 step 5).
func (c *Client) Sentinels(ctx context.Context) (map[string]string, error) {
	raw, err := c.call(ctx, "sentinels", nil)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var res map[string]string
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("egress client: decode sentinels: %w", err)
	}
	return res, nil
}

// OpenEgress opens a new network flow stream to the egress process.
func (c *Client) OpenEgress(ctx context.Context, hdr StreamHeader) (*link.Stream, error) {
	return c.sess.Open(ctx, link.KindEgress, hdr)
}

// OpenDNS opens a new DNS query stream to the egress process.
func (c *Client) OpenDNS(ctx context.Context) (*link.Stream, error) {
	return c.sess.Open(ctx, link.KindDNS, nil)
}

// Done closes when the egress process link ends.
func (c *Client) Done() <-chan struct{} { return c.sess.Done() }

// Close shuts down the link to the egress process.
func (c *Client) Close() error {
	_ = c.ctl.Close()
	err := c.sess.Close()
	<-c.done
	return err
}
