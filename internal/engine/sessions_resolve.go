package engine

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

const (
	maxBareLookupConcurrency = 8
	defaultWakeDialTimeout   = 5 * time.Minute
)

type openedSession struct {
	host    client.Host
	conn    SessionConn
	session client.Session
}

func (e *Engine) openSession(ctx context.Context, rawRef string, allowWake bool) (openedSession, error) {
	if strings.TrimSpace(rawRef) == "" {
		return openedSession{}, &Error{
			Code:    "missing_arg",
			Kind:    client.KindUsage,
			Message: "session is required",
			Try:     Try{Text: "Pass <host>/<session> or a unique session name."},
		}
	}
	parsed, err := ParseSessionAddress(rawRef)
	if err != nil {
		return openedSession{}, FromError(err)
	}
	switch parsed.Kind {
	case SessionAddressLast:
		last, ok := e.store.LoadLast()
		if !ok || last.Host == "" || last.ID == "" {
			return openedSession{}, &Error{
				Code:    "no_last_session",
				Kind:    client.KindNotFound,
				Message: "no last session recorded yet",
				Try:     Try{Action: "ls"},
			}
		}
		return e.openSessionOnHost(ctx, last.Host, last.ID, allowWake)
	case SessionAddressExplicit:
		return e.openSessionOnHost(ctx, parsed.Host, parsed.Ref, allowWake)
	default:
		return e.openBareSession(ctx, parsed.Ref, allowWake)
	}
}

func requireSessionLister(conn SessionConn) (sessionLister, error) {
	if lister, ok := conn.(sessionLister); ok {
		return lister, nil
	}
	return nil, &Error{
		Code:    "unsupported",
		Kind:    client.KindFailed,
		Message: "host connection does not support listing sessions",
		Try:     Try{Text: "Run against a live host helper connection."},
	}
}

func (e *Engine) openSessionOnHost(ctx context.Context, hostName, sessRef string, allowWake bool) (openedSession, error) {
	h, err := e.store.FindHost(hostName)
	if err != nil {
		return openedSession{}, FromError(err)
	}
	dialCtx := ctx
	dialTimeout := defaultListTimeout
	if allowWake {
		dialTimeout = defaultWakeDialTimeout
	} else {
		dialCtx = client.WithoutWake(ctx)
	}
	dctx, dcancel := context.WithTimeout(dialCtx, dialTimeout)
	conn, err := e.dialSession(dctx, h, false)
	dcancel()
	if err != nil {
		return openedSession{}, FromError(err)
	}
	lister, err := requireSessionLister(conn)
	if err != nil {
		conn.Close()
		return openedSession{}, err
	}
	listCtx, cancel := context.WithTimeout(dialCtx, defaultListTimeout)
	list, err := lister.Sessions(listCtx)
	cancel()
	if err != nil {
		conn.Close()
		return openedSession{}, FromError(err)
	}
	sess, err := findSessionInList(list, sessRef, h.Name)
	if err != nil {
		conn.Close()
		return openedSession{}, err
	}
	return openedSession{host: h, conn: conn, session: sess}, nil
}

type bareSessionMatch struct {
	host client.Host
	sess client.Session
}

type bareLookupFailure struct {
	Host string
	Err  error
}

type bareLookupFailureEntry struct {
	Host  string `json:"host"`
	Error string `json:"error"`
}

func (e *Engine) findBareMatchesOnHost(ctx context.Context, host client.Host, ref string) ([]bareSessionMatch, error) {
	hctx, cancel := context.WithTimeout(client.WithoutWake(ctx), defaultListTimeout)
	defer cancel()
	conn, err := e.dialSession(hctx, host, false)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	lister, err := requireSessionLister(conn)
	if err != nil {
		return nil, err
	}
	list, err := lister.Sessions(hctx)
	if err != nil {
		return nil, err
	}
	found := MatchBareSessions([]client.Host{host}, map[string][]client.Session{host.Name: list}, ref)
	out := make([]bareSessionMatch, len(found))
	for i, m := range found {
		out[i] = bareSessionMatch{host: m.Host, sess: m.Sess}
	}
	return out, nil
}

func (e *Engine) openBareSession(ctx context.Context, ref string, allowWake bool) (openedSession, error) {
	hosts, err := e.store.LoadHosts()
	if err != nil {
		return openedSession{}, FromError(err)
	}
	if len(hosts) == 0 {
		return openedSession{}, noHostsError()
	}
	var (
		mu       sync.Mutex
		matches  []bareSessionMatch
		failures []bareLookupFailure
		answered int
		wg       sync.WaitGroup
	)
	sem := make(chan struct{}, maxBareLookupConcurrency)
loop:
	for _, h := range hosts {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break loop
		}
		wg.Add(1)
		go func(host client.Host) {
			defer wg.Done()
			defer func() { <-sem }()
			found, ferr := e.findBareMatchesOnHost(ctx, host, ref)
			mu.Lock()
			defer mu.Unlock()
			if ferr != nil {
				failures = append(failures, bareLookupFailure{Host: host.Name, Err: ferr})
				return
			}
			answered++
			matches = append(matches, found...)
		}(h)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return openedSession{}, FromError(err)
	}
	slices.SortFunc(matches, func(a, b bareSessionMatch) int {
		if c := cmp.Compare(a.host.Name, b.host.Name); c != 0 {
			return c
		}
		return cmp.Compare(a.sess.ID, b.sess.ID)
	})
	slices.SortFunc(failures, func(a, b bareLookupFailure) int {
		return cmp.Compare(a.Host, b.Host)
	})
	if answered == 0 && len(failures) > 0 {
		if len(failures) == 1 {
			return openedSession{}, FromError(failures[0].Err)
		}
		first := FromError(failures[0].Err)
		return openedSession{}, &Error{
			Code:    first.Code,
			Kind:    first.Kind,
			Message: fmt.Sprintf("could not check any saved host (%s)", formatFailedHostErrors(failures)),
			Try:     Try{Text: "Specify <host>/<session>, or run " + brand.Name + " host ls."},
			Data:    marshalBareLookupFailures(failures),
		}
	}
	return e.resolveBareLookupResult(ctx, ref, allowWake, matches, failures)
}

func (e *Engine) resolveBareLookupResult(
	ctx context.Context,
	ref string,
	allowWake bool,
	matches []bareSessionMatch,
	failures []bareLookupFailure,
) (openedSession, error) {
	switch len(matches) {
	case 0:
		if len(failures) > 0 {
			return openedSession{}, &Error{
				Code:    "session_unsure",
				Kind:    client.KindUsage,
				Message: fmt.Sprintf("no session %q on answering hosts, and %s did not answer (%s)", ref, formatFailedHostList(failures), formatFailedHostErrors(failures)),
				Try:     Try{Text: "Specify <host>/<session>, or run " + brand.Name + " ls."},
				Data:    marshalBareLookupFailures(failures),
			}
		}
		return openedSession{}, &Error{
			Code:    "session_not_found",
			Kind:    client.KindNotFound,
			Message: fmt.Sprintf("no session %q on any saved host", ref),
			Try:     Try{Action: "ls"},
		}
	case 1:
		if len(failures) > 0 {
			m := matches[0]
			return openedSession{}, &Error{
				Code:    "session_unsure",
				Kind:    client.KindUsage,
				Message: fmt.Sprintf("%q is on %s, but %s did not answer (%s), so another host may have a matching session", ref, m.host.Name, formatFailedHostList(failures), formatFailedHostErrors(failures)),
				Try:     Try{Text: "Specify the full address, for example " + safeSessionAddrHint(m.host.Name, m.sess.ID) + "."},
				Data:    marshalBareLookupFailures(failures),
			}
		}
		return e.openSessionOnHost(ctx, matches[0].host.Name, matches[0].sess.ID, allowWake)
	default:
		addrs := make([]string, len(matches))
		for i, m := range matches {
			addrs[i] = m.host.Name + "/" + m.sess.ID
		}
		msg := fmt.Sprintf("%d sessions match %q: %s", len(matches), ref, strings.Join(addrs, ", "))
		var data json.RawMessage
		if len(failures) > 0 {
			msg += fmt.Sprintf("; could not check %s (%s)", formatFailedHostList(failures), formatFailedHostErrors(failures))
			data = marshalBareLookupFailures(failures)
		}
		return openedSession{}, &Error{
			Code:    "session_ambiguous",
			Kind:    client.KindUsage,
			Message: msg,
			Try:     Try{Text: "Specify the full address, for example " + safeSessionAddrHint(matches[0].host.Name, matches[0].sess.ID) + "."},
			Data:    data,
		}
	}
}

func formatFailedHostList(failures []bareLookupFailure) string {
	names := make([]string, len(failures))
	for i, f := range failures {
		names[i] = f.Host
	}
	return strings.Join(names, ", ")
}

func formatFailedHostErrors(failures []bareLookupFailure) string {
	parts := make([]string, len(failures))
	for i, f := range failures {
		parts[i] = f.Host + ": " + FromError(f.Err).Message
	}
	return strings.Join(parts, "; ")
}

func marshalBareLookupFailures(failures []bareLookupFailure) json.RawMessage {
	entries := make([]bareLookupFailureEntry, len(failures))
	for i, f := range failures {
		entries[i] = bareLookupFailureEntry{Host: f.Host, Error: FromError(f.Err).Message}
	}
	raw, _ := json.Marshal(struct {
		FailedHosts []bareLookupFailureEntry `json:"failed_hosts"`
	}{FailedHosts: entries})
	return raw
}

func findSessionInList(list []client.Session, ref, host string) (client.Session, error) {
	s, matches, ok := api.MatchSession(list, ref)
	if ok {
		return s, nil
	}
	if len(matches) == 0 {
		msg := fmt.Sprintf("no session %q on %s", ref, host)
		if api.LooksLikeID(ref) {
			msg = fmt.Sprintf("no session has the ID %q on %s", ref, host)
		}
		try := Try{Action: "ls"}
		if client.ValidHostName(host) {
			try.Args = []string{client.ShellQuote(host)}
		}
		return client.Session{}, &Error{
			Code:    "session_not_found",
			Kind:    client.KindNotFound,
			Message: msg,
			Try:     try,
		}
	}
	addrs := api.SessionAddresses(host, matches)
	return client.Session{}, &Error{
		Code:    "session_ambiguous",
		Kind:    client.KindUsage,
		Message: fmt.Sprintf("%d sessions are named %q on %s: %s", len(matches), ref, host, strings.Join(addrs, ", ")),
		Try:     Try{Text: "Use the immutable address, for example " + brand.Name + " show " + safeSessionAddrHint(host, matches[0].ID) + "."},
	}
}

func hasFeature(conn SessionConn, feature string) bool {
	if fc, ok := conn.(featureChecker); ok {
		return fc.HasFeature(feature)
	}
	return true
}
