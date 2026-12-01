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
	PolicyReplaceMaxRetries = 3
)

func (c *Conn) needPolicyReplace() error {
	if c.HasFeature(api.FeaturePolicyReplace) {
		return nil
	}
	return &UserError{
		Msg:  "the helper on " + c.Host.Name + " is too old for live policy updates",
		Hint: brand.Name + " host upgrade " + c.Host.Name,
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
	targetHosts := filterHostsForScope(hosts, scope)
	if len(targetHosts) == 0 {
		return PolicyPushResult{}, nil
	}

	type hostOut struct {
		host         string
		unreached    bool
		clearPending bool
		markPending  bool
		updated      []PolicyPushUpdate
		failed       []PolicyPushFailure
	}
	outs := make([]hostOut, len(targetHosts))
	var wg sync.WaitGroup
	for i, h := range targetHosts {
		wg.Add(1)
		go func(idx int, host Host) {
			defer wg.Done()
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
		if perr := st.ClearPolicyPending(ctx, hostName, true, false); perr != nil {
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
		out.clearPending = true
	} else {
		out.markPending = true
	}
	return out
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

func pushPolicyOnConn(ctx context.Context, conn *Conn, h Host, s Settings, sessions []Session, scope PolicyScope, onlyDrifted bool) ([]PolicyPushUpdate, []PolicyPushFailure, bool) {
	var targets []Session
	for _, sess := range sessions {
		if !SessionMatchesScope(s, h, sess, scope) {
			continue
		}
		if onlyDrifted && !SessionPolicyDrifted(s, &h, sess) {
			continue
		}
		targets = append(targets, sess)
	}
	if len(targets) == 0 {
		return nil, nil, true
	}

	var mu sync.Mutex
	var updated []PolicyPushUpdate
	var failed []PolicyPushFailure
	var wg sync.WaitGroup
	for _, sess := range targets {
		wg.Add(1)
		go func(sess Session) {
			defer wg.Done()
			upd, ferr := replaceSessionWithRetry(ctx, conn, h, s, sess)
			mu.Lock()
			defer mu.Unlock()
			if ferr != nil {
				code := ""
				var ue *UserError
				if errors.As(ferr, &ue) {
					code = ue.Code
				}
				failed = append(failed, PolicyPushFailure{
					Host:      h.Name,
					SessionID: sess.ID,
					Session:   sess.Name,
					Code:      code,
					Error:     ferr.Error(),
				})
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
// It sends NOTHING to a host not recorded in policy-pending.json, and sends NO
// config layers when config.toml fails to parse (spec 8.2 rule 4).
func DrainPendingPolicyForHost(ctx context.Context, h Host, conn *Conn, sessions []Session) (updatedCount int, lockdownApplied *bool) {
	if conn == nil || !conn.HasFeature(api.FeaturePolicyReplace) {
		return 0, nil
	}
	st := storeFromContext(ctx)
	pf := st.LoadPolicyPending()
	entry, ok := pf.Hosts[h.Name]
	if !ok {
		return 0, nil
	}
	pctx, cancel := context.WithTimeout(ctx, PolicyPushHostTimeout)
	defer cancel()

	// 1. Lockdown comes from no config file, so it applies even if config.toml is broken.
	if entry.Lockdown != nil {
		en := *entry.Lockdown
		if res, err := conn.PolicyLockdown(pctx, en); err == nil && len(res.Failed) == 0 {
			if cerr := st.ClearPolicyPending(pctx, h.Name, false, true); cerr != nil {
				DebugLog().Warn("clear pending lockdown state failed", "host", h.Name, "err", cerr)
			}
			lockdownApplied = &en
		}
	}

	// 2. Pending config layers require a valid config.toml (spec 8.2 rule 4).
	if entry.Layers {
		s, err := st.LoadSettingsRawStrict()
		if err != nil {
			return 0, lockdownApplied
		}
		fh, ferr := st.FindHost(h.Name)
		if ferr != nil {
			var un *UnknownNameError
			if !errors.As(ferr, &un) {
				DebugLog().Warn("reload host for pending policy drain failed", "host", h.Name, "err", ferr)
				return 0, lockdownApplied
			}
		} else {
			h = fh
		}
		if sessions == nil {
			sessions, err = conn.Sessions(pctx)
			if err != nil {
				return 0, lockdownApplied
			}
		}
		updated, _, allOK := pushPolicyOnConn(pctx, conn, h, s, sessions, PolicyScope{Kind: "all"}, false)
		updatedCount = len(updated)
		if allOK {
			if cerr := st.ClearPolicyPending(pctx, h.Name, true, false); cerr != nil {
				DebugLog().Warn("clear pending policy layers failed", "host", h.Name, "err", cerr)
			}
		}
	}
	return updatedCount, lockdownApplied
}

// LockdownHostResult summarizes applying lockdown on one host.
type LockdownHostResult struct {
	Host      string   `json:"host"`
	Updated   []string `json:"updated,omitempty"`
	Failed    []string `json:"failed,omitempty"`
	Unreached bool     `json:"unreached,omitempty"`
	Error     string   `json:"error,omitempty"`
}

// LockdownAllResult summarizes `policy lockdown` across all targeted hosts.
type LockdownAllResult struct {
	Enabled   bool                 `json:"enabled"`
	Hosts     []LockdownHostResult `json:"hosts,omitempty"`
	Unreached []string             `json:"unreached,omitempty"`
}

// ApplyLockdownToHosts records laptop lockdown.json and applies or lifts
// lockdown on each target host in parallel (5 s per host), recording any
// unreachable host in policy-pending.json so the next contact applies it
// (isolation spec 8.8 step 4).
func ApplyLockdownToHosts(ctx context.Context, hosts []Host, onlyHost string, enable bool) (LockdownAllResult, error) {
	st := storeFromContext(ctx)
	if err := st.SetLaptopLockdown(ctx, enable, onlyHost); err != nil {
		return LockdownAllResult{}, err
	}
	targets := hosts
	if onlyHost != "" {
		targets = filterHostsForScope(hosts, PolicyScope{Kind: "host", Name: onlyHost})
	}
	results := make([]LockdownHostResult, len(targets))
	var wg sync.WaitGroup
	for i, h := range targets {
		wg.Add(1)
		go func(idx int, host Host) {
			defer wg.Done()
			hctx, cancel := context.WithTimeout(ctx, PolicyPushHostTimeout)
			defer cancel()
			hr := LockdownHostResult{Host: host.Name}
			conn, err := dialHostForPolicy(hctx, host)
			if err != nil {
				hr.Unreached = true
				hr.Error = err.Error()
				results[idx] = hr
				return
			}
			defer conn.Close()
			res, err := conn.PolicyLockdown(hctx, enable)
			if err != nil {
				hr.Unreached = true
				hr.Error = err.Error()
				results[idx] = hr
				return
			}
			hr.Updated = res.Updated
			hr.Failed = res.Failed
			if len(res.Failed) > 0 {
				hr.Unreached = true
				hr.Error = fmt.Sprintf("%d sandbox(es) did not update", len(res.Failed))
			}
			results[idx] = hr
		}(i, h)
	}
	wg.Wait()

	out := LockdownAllResult{Enabled: enable, Hosts: results}
	var persistErrs []error
	for _, r := range results {
		if r.Unreached {
			out.Unreached = append(out.Unreached, r.Host)
			continue
		}
		if perr := st.ClearPolicyPending(ctx, r.Host, false, true); perr != nil {
			persistErrs = append(persistErrs, perr)
		}
	}
	sort.Strings(out.Unreached)
	if len(out.Unreached) > 0 {
		en := enable
		if perr := st.MarkPolicyPending(ctx, out.Unreached, false, &en); perr != nil {
			persistErrs = append(persistErrs, perr)
		}
	}
	if len(persistErrs) > 0 {
		return out, fmt.Errorf("record pending lockdown state: %w", errors.Join(persistErrs...))
	}
	return out, nil
}
