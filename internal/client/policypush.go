package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

const (
	// PolicyPushHostTimeout caps how long a live policy push waits for one host
	// (isolation spec 8.8 step 1).
	PolicyPushHostTimeout = 5 * time.Second
	// PolicyReplaceMaxRetries caps CAS retries on hash_mismatch (spec 8.8 step 1).
	PolicyReplaceMaxRetries      = 3
	policyPushHostConcurrency    = 8
	policyPushSessionConcurrency = 8
)

func (c *Conn) needPolicyReplace() error {
	if c.HasFeature(api.FeaturePolicyReplace) {
		return nil
	}
	return &UserError{
		Msg:  "the helper on " + c.Host.Name + " is too old for live policy updates",
		Hint: brand.Name + " host upgrade " + ShellWord(c.Host.Name),
		Code: "wall_helper_old",
	}
}

// PolicyReplace sends updated config layers and/or lockdown state to a running
// walled sandbox on c (isolation spec 8.8, 10.4).
func (c *Conn) PolicyReplace(ctx context.Context, a api.PolicyReplaceArgs) (api.PolicyReplaceResult, error) {
	if err := c.needPolicyReplace(); err != nil {
		return api.PolicyReplaceResult{}, err
	}
	var out api.PolicyReplaceResult
	if err := c.Call(ctx, api.OpPolicyReplace, a, &out); err != nil {
		return api.PolicyReplaceResult{}, err
	}
	return out, nil
}

// PolicyLockdown enables or lifts host-wide lockdown on c (writing/removing
// StateDir()/lockdown.json on the host and updating every running sandbox).
func (c *Conn) PolicyLockdown(ctx context.Context, enable bool) (api.PolicyLockdownResult, error) {
	if err := c.needPolicyReplace(); err != nil {
		return api.PolicyLockdownResult{}, err
	}
	var out api.PolicyLockdownResult
	if err := c.Call(ctx, api.OpPolicyLockdown, api.PolicyLockdownArgs{Enable: enable}, &out); err != nil {
		return api.PolicyLockdownResult{}, err
	}
	return out, nil
}

// PolicyPushUpdate describes one sandbox successfully updated by policy.replace.
type PolicyPushUpdate struct {
	Host       string   `json:"host"`
	SessionID  string   `json:"session_id"`
	Session    string   `json:"session"`
	LayersHash string   `json:"layers_hash"`
	NextStart  []string `json:"next_start,omitempty"`
}

// PolicyPushFailure describes one sandbox whose policy.replace failed.
type PolicyPushFailure struct {
	Host      string `json:"host"`
	SessionID string `json:"session_id"`
	Session   string `json:"session"`
	Code      string `json:"code,omitempty"`
	Error     string `json:"error"`
}

// PolicyPushResult summarizes a live policy push across hosts.
type PolicyPushResult struct {
	Updated   []PolicyPushUpdate  `json:"updated,omitempty"`
	Failed    []PolicyPushFailure `json:"failed,omitempty"`
	Unreached []string            `json:"unreached,omitempty"`
}

// dialHostForPolicy opens a background connection without waking stopped hosts.
// Tests may replace it.
var dialHostForPolicy = func(ctx context.Context, h Host) (*Conn, error) {
	return Dial(WithoutWake(ctx), h, false)
}

// PushPolicyToHosts pushes the current config.toml and hosts.toml layers in
// parallel to every matching running walled sandbox across hosts (5 s timeout
// per host, up to 3 CAS retries on hash_mismatch), recording any unreachable
// hosts in policy-pending.json (isolation spec 8.8 steps 1 and 3).
func PushPolicyToHosts(ctx context.Context, hosts []Host, scope PolicyScope, onlyDrifted bool) (PolicyPushResult, error) {
	st := storeFromContext(ctx)
	s, err := st.LoadSettingsRawStrict()
	if err != nil {
		return PolicyPushResult{}, err
	}
	return PushPolicyToHostsWithSettings(ctx, hosts, s, scope, onlyDrifted)
}

// PushPolicyToHostsWithSettings pushes the already-loaded raw settings snapshot
// s and hosts to matching running walled sandboxes without reloading config.toml.
func PushPolicyToHostsWithSettings(ctx context.Context, hosts []Host, s Settings, scope PolicyScope, onlyDrifted bool) (PolicyPushResult, error) {
	st := storeFromContext(ctx)
	targetHosts := filterHostsForScope(hosts, scope)
	if len(targetHosts) == 0 {
		return PolicyPushResult{}, nil
	}

	prePending, _ := st.LoadPolicyPending()

	type hostOut struct {
		host         string
		unreached    bool
		clearPending bool
		markPending  bool
		updated      []PolicyPushUpdate
		failed       []PolicyPushFailure
	}
	outs := make([]hostOut, len(targetHosts))
	sem := make(chan struct{}, policyPushHostConcurrency)
	var wg sync.WaitGroup
	for i, h := range targetHosts {
		wg.Add(1)
		go func(idx int, host Host) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				outs[idx] = hostOut{host: host.Name, unreached: true}
				return
			}
			hctx, cancel := context.WithTimeout(ctx, PolicyPushHostTimeout)
			defer cancel()
			r := pushPolicyToOneHost(hctx, host, s, scope, onlyDrifted)
			outs[idx] = hostOut(r)
		}(i, h)
	}
	wg.Wait()

	var res PolicyPushResult
	var toClear, toMark []string
	for _, o := range outs {
		if o.unreached {
			res.Unreached = append(res.Unreached, o.host)
			continue
		}
		res.Updated = append(res.Updated, o.updated...)
		res.Failed = append(res.Failed, o.failed...)
		if o.clearPending {
			toClear = append(toClear, o.host)
		} else if o.markPending {
			toMark = append(toMark, o.host)
		}
	}
	sort.Strings(res.Unreached)
	sort.Slice(res.Updated, func(i, j int) bool {
		if res.Updated[i].Host != res.Updated[j].Host {
			return res.Updated[i].Host < res.Updated[j].Host
		}
		return res.Updated[i].SessionID < res.Updated[j].SessionID
	})
	var persistErrs []error
	for _, hostName := range toClear {
		gen := prePending.Hosts[hostName].LayersGen
		if perr := st.ClearPolicyPendingIfGen(ctx, hostName, true, gen, false, 0); perr != nil {
			persistErrs = append(persistErrs, perr)
		}
	}
	markAll := append(slices.Clone(res.Unreached), toMark...)
	if len(markAll) > 0 {
		if perr := st.MarkPolicyPending(ctx, markAll, true, nil); perr != nil {
			persistErrs = append(persistErrs, perr)
		}
	}
	if len(persistErrs) > 0 {
		return res, fmt.Errorf("record pending policy state: %w", errors.Join(persistErrs...))
	}
	return res, nil
}

func filterHostsForScope(hosts []Host, scope PolicyScope) []Host {
	if scope.Kind != "host" || scope.Name == "" {
		return hosts
	}
	for _, h := range hosts {
		if h.Name == scope.Name {
			return []Host{h}
		}
	}
	return nil
}

func pushPolicyToOneHost(ctx context.Context, h Host, s Settings, scope PolicyScope, onlyDrifted bool) (out struct {
	host         string
	unreached    bool
	clearPending bool
	markPending  bool
	updated      []PolicyPushUpdate
	failed       []PolicyPushFailure
}) {
	out.host = h.Name
	conn, err := dialHostForPolicy(ctx, h)
	if err != nil {
		out.unreached = true
		return out
	}
	defer conn.Close()
	if !conn.HasFeature(api.FeaturePolicyReplace) {
		out.unreached = true
		return out
	}
	sessions, err := conn.Sessions(ctx)
	if err != nil {
		out.unreached = true
		return out
	}
	updated, failed, allOK := pushPolicyOnConn(ctx, conn, h, s, sessions, scope, onlyDrifted)
	out.updated = updated
	out.failed = failed
	if allOK || !hasRetryablePolicyFailure(failed) {
		if isHostWidePolicyScope(scope, h.Name) {
			out.clearPending = true
		}
	} else {
		out.markPending = true
	}
	return out
}

func isHostWidePolicyScope(scope PolicyScope, hostName string) bool {
	switch scope.Kind {
	case "", "all":
		return true
	case "host":
		return scope.Name == hostName
	default:
		return false
	}
}

func hasRetryablePolicyFailure(failed []PolicyPushFailure) bool {
	for _, f := range failed {
		if f.Code == "unknown_op" || f.Code == "wall_helper_old" {
			continue
		}
		if f.Code == "" && strings.Contains(f.Error, "unknown request") {
			continue
		}
		return true
	}
	return false
}

func policyPushFailureFor(hostName string, sess Session, ferr error) PolicyPushFailure {
	code := ""
	var ue *UserError
	if errors.As(ferr, &ue) {
		code = ue.Code
	}
	return PolicyPushFailure{
		Host:      hostName,
		SessionID: sess.ID,
		Session:   sess.Name,
		Code:      code,
		Error:     ferr.Error(),
	}
}

func pushPolicyOnConn(ctx context.Context, conn *Conn, h Host, s Settings, sessions []Session, scope PolicyScope, onlyDrifted bool) ([]PolicyPushUpdate, []PolicyPushFailure, bool) {
	var targets []Session
	var failed []PolicyPushFailure
	for _, sess := range sessions {
		if !SessionMatchesScope(s, h, sess, scope) {
			continue
		}
		if onlyDrifted {
			drifted, derr := SessionPolicyDrifted(s, &h, sess)
			if derr != nil {
				failed = append(failed, policyPushFailureFor(h.Name, sess, derr))
				continue
			}
			if !drifted {
				continue
			}
		}
		targets = append(targets, sess)
	}
	if len(targets) == 0 {
		return nil, failed, len(failed) == 0
	}

	var mu sync.Mutex
	var updated []PolicyPushUpdate
	sem := make(chan struct{}, policyPushSessionConcurrency)
	var wg sync.WaitGroup
	for _, sess := range targets {
		wg.Add(1)
		go func(sess Session) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				mu.Lock()
				failed = append(failed, policyPushFailureFor(h.Name, sess, ctx.Err()))
				mu.Unlock()
				return
			}
			upd, ferr := replaceSessionWithRetry(ctx, conn, h, s, sess)
			mu.Lock()
			defer mu.Unlock()
			if ferr != nil {
				failed = append(failed, policyPushFailureFor(h.Name, sess, ferr))
				return
			}
			updated = append(updated, upd)
		}(sess)
	}
	wg.Wait()
	return updated, failed, len(failed) == 0
}

func replaceSessionWithRetry(ctx context.Context, conn *Conn, h Host, s Settings, sess Session) (PolicyPushUpdate, error) {
	st := storeFromContext(ctx)
	expected := sess.LayersHash
	curSettings := s
	curHost := h
	for attempt := 0; attempt <= PolicyReplaceMaxRetries; attempt++ {
		if attempt > 0 {
			// Re-read laptop files before each CAS retry (spec 8.8 step 1).
			reloaded, rerr := st.LoadSettingsRawStrict()
			if rerr != nil {
				return PolicyPushUpdate{}, rerr
			}
			curSettings = reloaded
			fh, ferr := st.FindHost(h.Name)
			if ferr != nil {
				var un *UnknownNameError
				if !errors.As(ferr, &un) {
					return PolicyPushUpdate{}, ferr
				}
			} else {
				curHost = fh
			}
		}
		layers, matchedRepos, _, err := SessionConfigLayers(curSettings, &curHost, sess)
		if err != nil {
			return PolicyPushUpdate{}, err
		}
		res, err := conn.PolicyReplace(ctx, api.PolicyReplaceArgs{
			ID:           sess.ID,
			ExpectedHash: expected,
			Layers:       layers,
			RepoSections: matchedRepos,
		})
		if err == nil {
			return PolicyPushUpdate{
				Host:       h.Name,
				SessionID:  sess.ID,
				Session:    sess.Name,
				LayersHash: res.LayersHash,
				NextStart:  res.NextStart,
			}, nil
		}
		nextHash, isMismatch := hashMismatchFromErr(err)
		if !isMismatch || attempt == PolicyReplaceMaxRetries {
			return PolicyPushUpdate{}, err
		}
		expected = nextHash
	}
	return PolicyPushUpdate{}, errors.New("policy replace retries exhausted")
}

func hashMismatchFromErr(err error) (string, bool) {
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "hash_mismatch" {
		return "", false
	}
	var data map[string]string
	if len(ue.Data) > 0 && json.Unmarshal(ue.Data, &data) == nil {
		return data["layers_hash"], true
	}
	return "", true
}

// DrainPendingPolicyForHost sends any recorded pending lockdown and/or config
// layer updates to a host that was previously unreachable (spec 8.8 step 3 & 4).
// It sends NOTHING to a host not recorded in policy-pending.json, serialises
// pending delivery under PolicyLock with version checks so newer updates are
// never overwritten or erased, and surfaces read or persistence failures.
func DrainPendingPolicyForHost(ctx context.Context, h Host, conn *Conn, sessions []Session) (updatedCount int, lockdownApplied *bool, err error) {
	if conn == nil || !conn.HasFeature(api.FeaturePolicyReplace) {
		return 0, nil, nil
	}
	st := storeFromContext(ctx)
	pf, err := st.LoadPolicyPending()
	if err != nil {
		return 0, nil, fmt.Errorf("read pending policy state: %w", err)
	}
	if _, ok := pf.Hosts[h.Name]; !ok {
		return 0, nil, nil
	}
	pctx, cancel := context.WithTimeout(ctx, PolicyPushHostTimeout)
	defer cancel()

	unlock, err := LockPolicy(pctx)
	if err != nil {
		return 0, nil, fmt.Errorf("lock policy state: %w", err)
	}
	defer unlock()

	pf, err = st.LoadPolicyPending()
	if err != nil {
		return 0, nil, fmt.Errorf("read pending policy state: %w", err)
	}
	entry, ok := pf.Hosts[h.Name]
	if !ok {
		return 0, nil, nil
	}

	var persistErrs []error

	// 1. Lockdown comes from no config file, so it applies even if config.toml is broken.
	if entry.Lockdown != nil {
		en := *entry.Lockdown
		if res, lerr := conn.PolicyLockdown(pctx, en); lerr == nil && len(res.Failed) == 0 {
			if cerr := st.ClearPolicyPendingIfGen(pctx, h.Name, false, 0, true, entry.LockdownGen); cerr != nil {
				persistErrs = append(persistErrs, cerr)
			}
			lockdownApplied = &en
		}
	}

	// 2. Pending config layers require a valid config.toml (spec 8.2 rule 4).
	if entry.Layers {
		var clearErr error
		updatedCount, clearErr = drainPendingLayersForHost(pctx, st, h, conn, sessions, entry.LayersGen)
		if clearErr != nil {
			persistErrs = append(persistErrs, clearErr)
		}
	}
	if len(persistErrs) > 0 {
		return updatedCount, lockdownApplied, fmt.Errorf("clear pending policy state: %w", errors.Join(persistErrs...))
	}
	return updatedCount, lockdownApplied, nil
}

func drainPendingLayersForHost(ctx context.Context, st *Store, h Host, conn *Conn, sessions []Session, layersGen uint64) (int, error) {
	s, serr := st.LoadSettingsRawStrict()
	if serr != nil {
		return 0, nil //nolint:nilerr // spec 8.2 rule 4: broken config.toml sends no layers
	}
	fh, ferr := st.FindHost(h.Name)
	if ferr != nil {
		var un *UnknownNameError
		if !errors.As(ferr, &un) {
			DebugLog().Warn("reload host for pending policy drain failed", "host", h.Name, "err", ferr)
			return 0, nil
		}
	} else {
		h = fh
	}
	if sessions == nil {
		var lerr error
		sessions, lerr = conn.Sessions(ctx)
		if lerr != nil {
			return 0, nil //nolint:nilerr // transient list error keeps layers pending for next contact
		}
	}
	updated, failed, allOK := pushPolicyOnConn(ctx, conn, h, s, sessions, PolicyScope{Kind: "all"}, false)
	if allOK || !hasRetryablePolicyFailure(failed) {
		if cerr := st.ClearPolicyPendingIfGen(ctx, h.Name, true, layersGen, false, 0); cerr != nil {
			return len(updated), cerr
		}
	}
	return len(updated), nil
}

// LockdownHostResult summarizes applying lockdown on one host.
type LockdownHostResult struct {
	Host      string   `json:"host"`
	Updated   []string `json:"updated,omitempty"`
	Failed    []string `json:"failed,omitempty"`
	Unreached bool     `json:"unreached,omitempty"`
	Error     string   `json:"error,omitempty"`
}

// ApplyLockdownOnHost dials h without waking and applies or lifts host-wide
// lockdown over a background connection.
func ApplyLockdownOnHost(ctx context.Context, h Host, enable bool) (api.PolicyLockdownResult, error) {
	conn, err := dialHostForPolicy(ctx, h)
	if err != nil {
		return api.PolicyLockdownResult{}, err
	}
	defer conn.Close()
	return conn.PolicyLockdown(ctx, enable)
}
