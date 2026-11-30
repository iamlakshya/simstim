package egress

import (
	"fmt"

	"github.com/iamlakshya/simstim/internal/api"
)

// ReloadGen returns the monotonic reload generation of the active snapshot.
func (e *Engine) ReloadGen() uint64 {
	return e.snap.Load().reloadGen
}

// ClassifierConfig returns the active [classifier] configuration.
func (e *Engine) ClassifierConfig() api.ClassifierConfig {
	return e.snap.Load().classifier
}

// AllowedHostsSnapshot returns every explicitly allowed host pattern (allows,
// grants, agent hosts and preset hosts) for Step 2 lookalike comparisons.
func (e *Engine) AllowedHostsSnapshot() []string {
	s := e.snap.Load()
	var out []string
	add := func(list []rule) {
		for _, r := range list {
			if r.Host != "" {
				out = append(out, r.Host)
			}
		}
	}
	add(s.allows)
	add(s.grants)
	add(s.agentRules)
	add(s.presetList)
	return out
}

// AllowsHoldForUnknown reports whether dec is an unknown-destination decision
// that may open or retain a held request (unknown="ask", or unknown="classify"
// with classifier.unsure="ask").
func (e *Engine) AllowsHoldForUnknown(dec Decision) bool {
	if dec.Rule == "unknown:ask" {
		return true
	}
	if dec.Rule == "unknown:classify" {
		return e.ClassifierConfig().Unsure == api.ClassifierUnsureAsk
	}
	return false
}

func checkClassifierGrantAllowed(cur *policySnapshot, r rule, target string) (bool, error) {
	if locked, pat := matchesAnyLock(cur.locks, r); locked {
		return false, fmt.Errorf("egress: %w: %q is locked by %q. Try: remove the lock from config before allowing it", ErrPolicyLocked, target, pat)
	}
	if r.Kind == ruleExactHost && cur.isGatewayHost(r.Host) {
		return false, fmt.Errorf("egress: %w: %s", ErrPolicyLocked, gatewayDirectDenyHint(r.Host))
	}
	if denied, _ := matchesAnyLock(cur.denies, r); denied {
		return false, nil
	}
	return true, nil
}

// AllowIfGen installs a session allow rule only if Engine has not reloaded
// since gen, still has unknown="classify", and does not deny or lock target.
func (e *Engine) AllowIfGen(target string, gen uint64) (*policySnapshot, bool, error) {
	r, err := parseRule(target, false)
	if err != nil {
		return nil, false, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	cur := e.snap.Load()
	if e.reloadGen != gen || cur.unknown != UnknownClassify {
		return nil, false, nil
	}
	ok, err := checkClassifierGrantAllowed(cur, r, target)
	if err != nil || !ok {
		return nil, false, err
	}
	next := *cur
	next.grants = append(append([]rule(nil), cur.grants...), r)
	e.snap.Store(&next)
	return &next, true, nil
}

// AllowOnceIfGen installs a one-shot allow rule only if Engine has not reloaded
// since gen, still has unknown="classify", and does not deny or lock target.
func (e *Engine) AllowOnceIfGen(target string, count int, gen uint64) (bool, error) {
	if count <= 0 {
		count = 1
	}
	r, err := parseRule(target, false)
	if err != nil {
		return false, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	cur := e.snap.Load()
	if e.reloadGen != gen || cur.unknown != UnknownClassify {
		return false, nil
	}
	ok, err := checkClassifierGrantAllowed(cur, r, target)
	if err != nil || !ok {
		return false, err
	}
	e.onceSeq++
	id := fmt.Sprintf("once-%d", e.onceSeq)
	e.onceRules = append(e.onceRules, onceRule{id: id, rule: r, remaining: count})
	return true, nil
}
