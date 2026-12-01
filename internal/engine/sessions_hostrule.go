package engine

import (
	"context"
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/client"
)

// CandidateRuleMeta carries the host-rule provenance for a candidate list
// produced by client.ResolveHost (isolation spec 18.2).
type CandidateRuleMeta struct {
	Candidates []client.Host
	Source     string // e.g. "rule"
	Reason     string // e.g. "from the rule for github.com/acme/*"
	RuleLabel  string // e.g. "github.com/acme/*"
}

// StartSessionOnCandidates runs a session start across an ordered sandbox.host
// candidate list (isolation spec 18.2). When runPrepared is nil, each candidate
// runs PrepareSessionStart followed by StartPreparedSession so admission errors
// (such as no_room) fail over to the next host and rule attribution is emitted
// only after admission succeeds. When runPrepared is non-nil (for `--count` or
// non-TTY exec), it receives prep and an onAdmitted callback to invoke once a
// session is admitted, and returns (admitted, err): if admitted is false and
// err is a pass-over error, the loop passes over the candidate and tries the
// next host.
func (e *Engine) StartSessionOnCandidates(
	ctx context.Context,
	req StartSessionRequest,
	meta CandidateRuleMeta,
	runPrepared func(prep *PreparedSessionStart, onAdmitted func()) (admitted bool, err error),
	obs Observer,
) (*StartSessionResult, error) {
	obs = SafeObserver(obs)
	return e.startOnCandidates(req.Host, meta, func(cand client.Host, passed []client.HostPassOver) (*StartSessionResult, bool, error) {
		candReq := candidateStartRequest(req, cand, meta)
		if runPrepared != nil {
			return e.startPreparedOnCandidate(ctx, candReq, meta, passed, runPrepared, obs)
		}
		res, err := e.StartSession(ctx, candReq, obs)
		if err != nil {
			return nil, false, err
		}
		emitHostRuleAttribution(obs, passed, cand.Name, meta.Source, meta.Reason)
		return res, true, nil
	})
}

func (e *Engine) startOnCandidates(
	fallback client.Host,
	meta CandidateRuleMeta,
	try func(cand client.Host, passed []client.HostPassOver) (res *StartSessionResult, admitted bool, err error),
) (*StartSessionResult, error) {
	cands := meta.Candidates
	if len(cands) == 0 {
		cands = []client.Host{fallback}
	}
	var passed []client.HostPassOver
	for _, cand := range cands {
		res, admitted, err := try(cand, passed)
		if err == nil {
			return res, nil
		}
		if admitted || len(cands) == 1 {
			return nil, err
		}
		reason, passOver := client.HostPassOverReason(err)
		if !passOver {
			return nil, err
		}
		passed = append(passed, client.HostPassOver{Host: cand.Name, Reason: reason})
	}
	allHosts, _ := e.store.LoadHosts()
	return nil, client.NoHostError(meta.RuleLabel, passed, allHosts)
}

func candidateStartRequest(req StartSessionRequest, cand client.Host, meta CandidateRuleMeta) StartSessionRequest {
	candReq := req
	candReq.Host = cand
	if meta.Source == "rule" && candReq.PlacedBy == "" {
		candReq.PlacedBy = "rule"
		candReq.PlaceReason = meta.Reason
	}
	return candReq
}

func (e *Engine) startPreparedOnCandidate(
	ctx context.Context,
	candReq StartSessionRequest,
	meta CandidateRuleMeta,
	passed []client.HostPassOver,
	runPrepared func(prep *PreparedSessionStart, onAdmitted func()) (admitted bool, err error),
	obs Observer,
) (*StartSessionResult, bool, error) {
	prep, err := e.PrepareSessionStart(ctx, candReq, obs)
	if err != nil {
		return nil, false, err
	}
	defer prep.Close()

	emitted := false
	onAdmitted := func() {
		if !emitted {
			emitted = true
			emitHostRuleAttribution(obs, passed, candReq.Host.Name, meta.Source, meta.Reason)
		}
	}
	admitted, err := runPrepared(prep, onAdmitted)
	if err != nil {
		return nil, admitted, err
	}
	onAdmitted()
	return &StartSessionResult{Host: candReq.Host}, true, nil
}

// StartAgentFolderSessionCandidates starts a `<tool> run <agent>` session
// across an ordered sandbox.host candidate list, failing over on pass-over
// errors and emitting pass-over and rule attribution notices.
func (e *Engine) StartAgentFolderSessionCandidates(
	ctx context.Context,
	req AgentFolderSessionRequest,
	meta CandidateRuleMeta,
	obs Observer,
) (*StartSessionResult, error) {
	obs = SafeObserver(obs)
	return e.startOnCandidates(req.Host, meta, func(cand client.Host, passed []client.HostPassOver) (*StartSessionResult, bool, error) {
		candReq := req
		candReq.Host = cand
		if meta.Source == "rule" && candReq.PlacedBy == "" {
			candReq.PlacedBy = "rule"
			candReq.PlaceReason = meta.Reason
		}
		res, err := e.StartAgentFolderSession(ctx, candReq, obs)
		if err != nil {
			return nil, false, err
		}
		emitHostRuleAttribution(obs, passed, cand.Name, meta.Source, meta.Reason)
		return res, true, nil
	})
}

func emitHostRuleAttribution(obs Observer, passed []client.HostPassOver, hostName, source, reason string) {
	if len(passed) > 0 {
		emitSayStep(obs, "session.host_pass_over", client.FormatPassOverNotice(passed, hostName))
	}
	if source == "rule" && reason != "" {
		emitSayStep(obs, "session.host_rule", fmt.Sprintf("%s, %s.", client.CleanLine(hostName), client.CleanLine(reason)))
	}
}

// excludedSetItems returns names negated by --set <key>=!<name> overrides in
// order (a later positive --set <key>=<name> clears the negation).
func excludedSetItems(sets []string, wantKey string) map[string]bool {
	var excluded map[string]bool
	for _, expr := range sets {
		key, val, ok := strings.Cut(expr, "=")
		if !ok || strings.ToLower(strings.TrimSpace(key)) != wantKey {
			continue
		}
		for _, part := range strings.Split(val, ",") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			if name, neg := strings.CutPrefix(p, "!"); neg {
				name = strings.TrimSpace(name)
				if name != "" {
					if excluded == nil {
						excluded = map[string]bool{}
					}
					excluded[name] = true
				}
			} else if excluded != nil {
				delete(excluded, p)
			}
		}
	}
	return excluded
}

func filterExcludedNames(names []string, excluded map[string]bool) []string {
	if len(excluded) == 0 || len(names) == 0 {
		return names
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		if !excluded[n] {
			out = append(out, n)
		}
	}
	return out
}
