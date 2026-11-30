package classify

import (
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

// RecordRefusal counts one refused host toward the 5-distinct-hosts-in-10-minute
// circuit breaker (spec 7.2). Repeated refused flows to the same normalised host
// within the window count as one refusal.
func (c *Classifier) RecordRefusal(host string) {
	if c == nil {
		return
	}
	key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if key == "" {
		return
	}
	c.mu.Lock()
	c.recordRefusalLocked(key, c.now())
	c.mu.Unlock()
}

// ResetRefusals clears the 5-in-10-minute refusal circuit breaker (called when
// the user runs a live policy command).
func (c *Classifier) ResetRefusals() {
	if c == nil {
		return
	}
	c.mu.Lock()
	clear(c.refusals)
	c.paused = false
	c.mu.Unlock()
}

// Paused reports whether the classifier is paused after refusing 5 distinct
// hosts in 10 minutes.
func (c *Classifier) Paused() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	c.pruneRefusalsLocked(c.now())
	p := c.paused
	c.mu.Unlock()
	return p
}

func (c *Classifier) consumeRateLocked(now time.Time) bool {
	cutoff := now.Add(-time.Minute)
	keep := c.calls[:0]
	for _, t := range c.calls {
		if !t.Before(cutoff) {
			keep = append(keep, t)
		}
	}
	c.calls = keep
	if len(c.calls) >= c.rateLimit {
		return false
	}
	c.calls = append(c.calls, now)
	return true
}

// recordRefusalLocked keeps at most api.ClassifierRefusalLimit distinct recent
// hosts within the refusal window so refused traffic cannot grow memory or
// pruning work without bound.
func (c *Classifier) recordRefusalLocked(host string, now time.Time) {
	c.pruneRefusalsLocked(now)
	if c.refusals == nil {
		c.refusals = map[string]time.Time{}
	}
	if _, exists := c.refusals[host]; !exists && len(c.refusals) >= api.ClassifierRefusalLimit {
		oldestHost := ""
		var oldestTS time.Time
		for h, ts := range c.refusals {
			if oldestHost == "" || ts.Before(oldestTS) {
				oldestHost = h
				oldestTS = ts
			}
		}
		if oldestHost != "" {
			delete(c.refusals, oldestHost)
		}
	}
	c.refusals[host] = now
	if len(c.refusals) >= api.ClassifierRefusalLimit {
		c.paused = true
	}
}

func (c *Classifier) pruneRefusalsLocked(now time.Time) {
	cutoff := now.Add(-api.ClassifierRefusalWindow)
	for host, ts := range c.refusals {
		if ts.Before(cutoff) {
			delete(c.refusals, host)
		}
	}
	c.paused = len(c.refusals) >= api.ClassifierRefusalLimit
}
