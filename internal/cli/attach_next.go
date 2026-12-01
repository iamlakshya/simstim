package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

const defaultDetachWaitingTimeout = 2 * time.Second

// detachWaitingTimeout bounds how long post-detach checks wait for saved hosts
// to report waiting sessions so detaching stays snappy even if a host is away.
var detachWaitingTimeout = defaultDetachWaitingTimeout

// attachListAll is overridden in tests to inject multi-host session snapshots.
var attachListAll = listAll

type waitingCandidate struct {
	Host    string
	Session client.Session
}

// pickLongestWaiting returns the session currently in StateNeedsInput that has
// waited longest across results, optionally excluding one session (such as the
// session the user just detached from).
func pickLongestWaiting(results []hostSessions, excludeHost, excludeID string) (waitingCandidate, bool) {
	var best waitingCandidate
	found := false
	for _, r := range results {
		for _, s := range r.Sessions {
			if s.State != api.StateNeedsInput || client.Ended(s) {
				continue
			}
			if excludeID != "" && r.Host == excludeHost && s.ID == excludeID {
				continue
			}
			cand := waitingCandidate{Host: r.Host, Session: s}
			if !found || waitedLonger(cand, best) {
				best = cand
				found = true
			}
		}
	}
	return best, found
}

func waitedLonger(a, b waitingCandidate) bool {
	ta := waitingTimestamp(a.Session)
	tb := waitingTimestamp(b.Session)
	switch {
	case !ta.IsZero() && !tb.IsZero():
		if !ta.Equal(tb) {
			return ta.Before(tb)
		}
	case !ta.IsZero() && tb.IsZero():
		return true
	case ta.IsZero() && !tb.IsZero():
		return false
	}
	if a.Host != b.Host {
		return a.Host < b.Host
	}
	return a.Session.ID < b.Session.ID
}

func waitingTimestamp(s client.Session) time.Time {
	if !s.Since.IsZero() {
		return s.Since
	}
	return s.CreatedAt
}

// nextWaitingAddress queries saved hosts without waking stopped machines and
// returns the address of the session that has waited longest for input. When
// hosts answer and none waits, it returns KindNotFound (exit code 3).
func nextWaitingAddress(ctx context.Context) (address, error) {
	st := client.StoreFromContext(ctx)
	hosts, err := st.LoadHosts()
	if err != nil {
		return address{}, err
	}
	if len(hosts) == 0 {
		return address{}, &client.UserError{
			Msg:  "no hosts yet",
			Hint: brand.Name + " host add <name>",
			Code: "no_hosts",
		}
	}
	results := attachListAll(ctx, hosts)
	rememberListsOn(st, results)

	answered := false
	var firstErr error
	for _, r := range results {
		if r.err != nil {
			if firstErr == nil {
				firstErr = r.err
			}
			continue
		}
		answered = true
	}
	if !answered && firstErr != nil {
		return address{}, firstErr
	}
	cand, ok := pickLongestWaiting(results, "", "")
	if !ok {
		return address{}, &client.UserError{
			Msg:  "no session needs you",
			Hint: brand.Name + " ls",
			Code: "none_waiting",
			Kind: client.KindNotFound,
		}
	}
	h, err := st.FindHost(cand.Host)
	if err != nil {
		return address{}, err
	}
	return address{
		host: h,
		ref:  cand.Session.ID,
		byID: true,
		gone: fmt.Sprintf("%s on %s is gone", shown(nameOf(cand.Session)), shown(h.Name)),
	}, nil
}

// nextWaitingDetachLine returns a one-line stderr notice after a detach when
// another session across saved hosts is waiting for input. It uses a short
// timeout and never wakes stopped hosts.
func nextWaitingDetachLine(ctx context.Context, excludeHost, excludeID string) string {
	if ctx.Err() != nil {
		return ""
	}
	st := client.StoreFromContext(ctx)
	hosts, err := st.LoadHosts()
	if err != nil || len(hosts) == 0 {
		return ""
	}
	qctx, cancel := context.WithTimeout(ctx, detachWaitingTimeout)
	defer cancel()

	results := attachListAll(qctx, hosts)
	rememberListsOn(st, results)
	cand, ok := pickLongestWaiting(results, excludeHost, excludeID)
	if !ok {
		return ""
	}
	return formatWaitingDetachLine(cand)
}

func formatWaitingDetachLine(cand waitingCandidate) string {
	return fmt.Sprintf("%s on %s needs you: %s attach --next", shown(nameOf(cand.Session)), shown(cand.Host), brand.Name)
}
