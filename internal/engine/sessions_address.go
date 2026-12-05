package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

// SessionAddressKind classifies a parsed session address.
type SessionAddressKind int

const (
	// SessionAddressLast is "-", naming the session last attached to.
	SessionAddressLast SessionAddressKind = iota
	// SessionAddressExplicit is "<host>/<session>".
	SessionAddressExplicit
	// SessionAddressBare is a bare "<session>" ID or name without a host.
	SessionAddressBare
)

// ParsedSessionAddress is the canonical parsed form of a session address shared
// by engine, API, MCP and CLI callers.
type ParsedSessionAddress struct {
	Kind SessionAddressKind
	Host string
	Ref  string
}

// ParseSessionAddress parses "-", "<host>/<session>" or bare "<session>" after
// trimming surrounding whitespace.
func ParseSessionAddress(raw string) (ParsedSessionAddress, error) {
	ref := strings.TrimSpace(raw)
	switch {
	case ref == "-":
		return ParsedSessionAddress{Kind: SessionAddressLast}, nil
	case ref == "" || strings.Contains(ref, "/"):
		hn, sessRef, err := client.SplitTarget(ref)
		if err != nil {
			return ParsedSessionAddress{}, err
		}
		if strings.TrimSpace(hn) == "" || strings.TrimSpace(sessRef) == "" {
			return ParsedSessionAddress{}, &client.UserError{
				Msg:  fmt.Sprintf("%q is not host/session", ref),
				Hint: brand.Name + " ls",
				Code: "bad_address",
				Kind: client.KindUsage,
			}
		}
		return ParsedSessionAddress{Kind: SessionAddressExplicit, Host: hn, Ref: sessRef}, nil
	default:
		return ParsedSessionAddress{Kind: SessionAddressBare, Ref: ref}, nil
	}
}

// BareSessionMatch is a session matching a bare reference on one host.
type BareSessionMatch struct {
	Host client.Host
	Sess client.Session
	ByID bool
}

// MatchBareSessions finds sessions matching ref across hosts using one
// canonical per-host rule: ID matches win over name matches on each host, and
// an ID-shaped word matches IDs alone.
func MatchBareSessions(hosts []client.Host, lists map[string][]client.Session, ref string) []BareSessionMatch {
	idOnly := api.LooksLikeID(ref)
	var all []BareSessionMatch
	for _, h := range hosts {
		var ids, names []BareSessionMatch
		for _, s := range lists[h.Name] {
			switch {
			case ref == s.ID:
				ids = append(ids, BareSessionMatch{Host: h, Sess: s, ByID: true})
			case ref == s.Name && !idOnly:
				names = append(names, BareSessionMatch{Host: h, Sess: s, ByID: false})
			}
		}
		if len(ids) > 0 {
			all = append(all, ids...)
		} else {
			all = append(all, names...)
		}
	}
	return all
}

// HostLookupResult reports one host's session list lookup result.
type HostLookupResult struct {
	Host     string
	Sessions []client.Session
	At       time.Time
	Err      error
}

// ResolveSessionOptions configures Engine.ResolveSessionAddress lookup policy.
type ResolveSessionOptions struct {
	// UseCache consults the session cache first, querying stale hosts older
	// than CacheTTL and falling back to unasked hosts when no match is found.
	UseCache bool
	CacheTTL time.Duration
	// Strict fails with BareResolutionUnsure when one host matches but another
	// saved host failed to answer.
	Strict bool
	// ListHosts optionally overrides concurrent host session listing.
	ListHosts func(ctx context.Context, hosts []client.Host) []HostLookupResult
}

// ResolvedSessionAddress is a resolved target host and session reference ready
// to dial and verify against that host's live list.
type ResolvedSessionAddress struct {
	Host       client.Host
	Ref        string
	ByID       bool
	LastName   string
	Unanswered []string
}

// BareResolutionKind identifies why bare session resolution could not choose a
// single host.
type BareResolutionKind int

// BareResolutionKind outcomes returned by BareSessionResolutionError.
const (
	BareResolutionNotFound BareResolutionKind = iota
	BareResolutionAmbiguous
	BareResolutionUnsure
)

// BareSessionResolutionError carries structured lookup diagnostics so adapters
// (such as the CLI) can render command-specific hints and spelling suggestions
// without duplicating lookup or matching logic.
type BareSessionResolutionError struct {
	Kind       BareResolutionKind
	Ref        string
	Lists      map[string][]client.Session
	Matches    []BareSessionMatch
	Unanswered []string
}

func (e *BareSessionResolutionError) Error() string {
	switch e.Kind {
	case BareResolutionNotFound:
		return fmt.Sprintf("no session %q on any host", e.Ref)
	case BareResolutionAmbiguous:
		return fmt.Sprintf("%d sessions match %q", len(e.Matches), e.Ref)
	case BareResolutionUnsure:
		return fmt.Sprintf("could not verify %q across unanswered hosts (%s)", e.Ref, strings.Join(e.Unanswered, ", "))
	default:
		return fmt.Sprintf("could not resolve session %q", e.Ref)
	}
}

// ResolveSessionAddress resolves "-", "<host>/<session>" or bare "<session>"
// against e.store using explicit lookup policy options.
func (e *Engine) ResolveSessionAddress(ctx context.Context, rawRef string, opts ResolveSessionOptions) (ResolvedSessionAddress, error) {
	parsed, err := ParseSessionAddress(rawRef)
	if err != nil {
		return ResolvedSessionAddress{}, err
	}
	switch parsed.Kind {
	case SessionAddressLast:
		return e.resolveLastSessionAddress()
	case SessionAddressExplicit:
		h, err := e.store.FindHost(parsed.Host)
		if err != nil {
			return ResolvedSessionAddress{}, err
		}
		return ResolvedSessionAddress{Host: h, Ref: parsed.Ref}, nil
	default:
		return e.resolveBareSessionAddress(ctx, parsed.Ref, opts)
	}
}

func (e *Engine) resolveLastSessionAddress() (ResolvedSessionAddress, error) {
	last, ok := e.store.LoadLast()
	if !ok {
		return ResolvedSessionAddress{}, &client.UserError{
			Msg:  "no session has been attached yet",
			Hint: brand.Name + " ls",
			Code: "no_last_session",
			Kind: client.KindNotFound,
		}
	}
	h, err := e.store.FindHost(last.Host)
	var unknown *client.UnknownNameError
	switch {
	case errors.As(err, &unknown):
		return ResolvedSessionAddress{}, &client.UserError{
			Msg:  fmt.Sprintf("the last session was on %q, which is no longer a saved host", last.Host),
			Hint: brand.Name + " ls",
			Code: "host_not_found",
			Kind: client.KindNotFound,
		}
	case err != nil:
		return ResolvedSessionAddress{}, err
	}
	return ResolvedSessionAddress{Host: h, Ref: last.ID, ByID: true, LastName: last.Name}, nil
}

func (e *Engine) resolveBareSessionAddress(ctx context.Context, ref string, opts ResolveSessionOptions) (ResolvedSessionAddress, error) {
	hosts, err := e.store.LoadHosts()
	if err != nil {
		return ResolvedSessionAddress{}, err
	}
	if len(hosts) == 0 {
		return ResolvedSessionAddress{}, &client.UserError{
			Msg:  "no hosts yet",
			Hint: brand.Name + " host add <name>",
			Code: "no_hosts",
		}
	}
	listFn := opts.ListHosts
	if listFn == nil {
		listFn = e.listHostsForBareLookup
	}
	st := &bareHostLookup{
		store:  e.store,
		listFn: listFn,
		lists:  map[string][]client.Session{},
		asked:  map[string]bool{},
	}
	if opts.UseCache {
		stale := st.seedFromCache(hosts, opts.CacheTTL)
		st.ask(ctx, stale)
		matches := MatchBareSessions(hosts, st.lists, ref)
		if len(matches) == 0 {
			st.ask(ctx, st.unasked(hosts))
			matches = MatchBareSessions(hosts, st.lists, ref)
		}
		return finalizeBareAddress(ref, st.lists, matches, st.unanswered, opts.Strict)
	}
	st.ask(ctx, hosts)
	matches := MatchBareSessions(hosts, st.lists, ref)
	return finalizeBareAddress(ref, st.lists, matches, st.unanswered, opts.Strict)
}

type bareHostLookup struct {
	store      *client.Store
	listFn     func(context.Context, []client.Host) []HostLookupResult
	lists      map[string][]client.Session
	asked      map[string]bool
	unanswered []string
}

func (b *bareHostLookup) seedFromCache(hosts []client.Host, ttl time.Duration) []client.Host {
	cache := b.store.LoadSessionCache()
	now := time.Now()
	var stale []client.Host
	for _, h := range hosts {
		b.lists[h.Name] = cache.Sessions[h.Name]
		if seen, ok := cache.Seen[h.Name]; !ok || seen.After(now) || now.Sub(seen) > ttl {
			stale = append(stale, h)
		}
	}
	return stale
}

func (b *bareHostLookup) unasked(hosts []client.Host) []client.Host {
	var rest []client.Host
	for _, h := range hosts {
		if !b.asked[h.Name] {
			rest = append(rest, h)
		}
	}
	return rest
}

func (b *bareHostLookup) ask(ctx context.Context, targets []client.Host) {
	if len(targets) == 0 {
		return
	}
	results := b.listFn(ctx, targets)
	remember := map[string]client.HostList{}
	for _, r := range results {
		b.asked[r.Host] = true
		if r.Err != nil {
			if !slices.Contains(b.unanswered, r.Host) {
				b.unanswered = append(b.unanswered, r.Host)
			}
			continue
		}
		at := r.At
		if at.IsZero() {
			at = time.Now()
		}
		remember[r.Host] = client.HostList{Sessions: r.Sessions, At: at}
		b.lists[r.Host] = r.Sessions
	}
	if len(remember) > 0 {
		b.store.RememberLists(remember)
	}
}

func finalizeBareAddress(ref string, lists map[string][]client.Session, matches []BareSessionMatch, unanswered []string, strict bool) (ResolvedSessionAddress, error) {
	oneHost := len(matches) > 0 && !slices.ContainsFunc(matches, func(m BareSessionMatch) bool {
		return m.Host.Name != matches[0].Host.Name
	})
	if oneHost && strict && len(unanswered) > 0 {
		return ResolvedSessionAddress{}, &BareSessionResolutionError{
			Kind:       BareResolutionUnsure,
			Ref:        ref,
			Lists:      lists,
			Matches:    matches,
			Unanswered: unanswered,
		}
	}
	switch {
	case len(matches) == 0:
		return ResolvedSessionAddress{}, &BareSessionResolutionError{
			Kind:       BareResolutionNotFound,
			Ref:        ref,
			Lists:      lists,
			Unanswered: unanswered,
		}
	case oneHost:
		return ResolvedSessionAddress{Host: matches[0].Host, Ref: ref, Unanswered: unanswered}, nil
	default:
		return ResolvedSessionAddress{}, &BareSessionResolutionError{
			Kind:       BareResolutionAmbiguous,
			Ref:        ref,
			Lists:      lists,
			Matches:    matches,
			Unanswered: unanswered,
		}
	}
}

func (e *Engine) listHostsForBareLookup(ctx context.Context, hosts []client.Host) []HostLookupResult {
	results := make([]HostLookupResult, len(hosts))
	sem := make(chan struct{}, maxBareLookupConcurrency)
	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, host client.Host) {
			defer wg.Done()
			defer func() { <-sem }()
			results[i].Host = host.Name
			hctx, cancel := context.WithTimeout(client.WithoutWake(ctx), defaultListTimeout)
			defer cancel()
			conn, err := e.dialSession(hctx, host, false)
			if err != nil {
				results[i].Err = err
				return
			}
			defer conn.Close()
			lister, err := requireSessionLister(conn)
			if err != nil {
				results[i].Err = err
				return
			}
			list, err := lister.Sessions(hctx)
			if err != nil {
				results[i].Err = err
				return
			}
			results[i].Sessions = list
			results[i].At = time.Now()
		}(i, h)
	}
	wg.Wait()
	return results
}
