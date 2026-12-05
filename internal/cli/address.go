package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

// Addresses (docs/contributing/cli-spec.md 9.2). An address names a
// session in one of three forms: <host>/<session>, <session> alone, or -,
// the session last attached to. Parsing, bare-name lookup and session
// matching live in internal/engine (decision 0066); this file adapts those
// results to CLI suggestions, warnings and live-list verification.

// staleAfter is the age after which an address without a host re-queries hosts (C-3).
const staleAfter = 60 * time.Second

// address is a session that a command line names, before the command
// dials its host.
type address struct {
	host client.Host
	// ref finds the session in the host's list, by its ID or its name: the
	// word that the user typed, or for "-" and a picked row, the ID.
	ref string
	// byID is true for "-" and a picked row: ref is a known ID, which finds
	// the session by its ID alone, never by a name, so that a session named
	// like that ID is never taken for it.
	byID bool
	// gone, with byID, is the error's message when the session is no longer
	// there, so that it names the session by its name, not by an ID that
	// the user did not type.
	gone string
}

// resolveAddress reads word, an address, through the shared engine resolver.
// An address without a host consults the session cache before re-querying
// hosts. strict is for a command that deletes: an address without a host then
// fails when a host did not answer, because that host may have a session of
// the same name.
func resolveAddress(cmd *cobra.Command, word string, strict bool) (address, error) {
	ctx := context.Background()
	if cmd != nil && cmd.Context() != nil {
		ctx = cmd.Context()
	}
	res, err := appFrom(cmd).engine.ResolveSessionAddress(ctx, word, engine.ResolveSessionOptions{
		UseCache: true,
		CacheTTL: staleAfter,
		Strict:   strict,
		ListHosts: func(lctx context.Context, hosts []client.Host) []engine.HostLookupResult {
			raw := listAll(lctx, hosts)
			out := make([]engine.HostLookupResult, len(raw))
			for i, r := range raw {
				out[i] = engine.HostLookupResult{
					Host:     r.Host,
					Sessions: r.Sessions,
					At:       r.at,
					Err:      r.err,
				}
			}
			return out
		},
	})
	if err != nil {
		var bareErr *engine.BareSessionResolutionError
		if errors.As(err, &bareErr) {
			return address{}, formatBareResolutionError(cmd, bareErr)
		}
		return address{}, err
	}
	if len(res.Unanswered) > 0 {
		note(cmd, "hosts_unreached", fmt.Sprintf("%s did not answer, so %s as last seen.", joinAnd(res.Unanswered), plural(len(res.Unanswered), "its sessions are", "their sessions are")))
	}
	a := address{host: res.Host, ref: res.Ref, byID: res.ByID}
	if res.ByID {
		name := res.LastName
		if name == "" {
			name = "the session"
		}
		a.gone = fmt.Sprintf("the last session, %s on %s, is gone", shown(name), shown(res.Host.Name))
	}
	return a, nil
}

// sessionArg is the address that the command line names, or, with none,
// the session that the user picks (cli-spec 6.3).
func sessionArg(cmd *cobra.Command, args []string, strict bool) (address, error) {
	if len(args) > 0 {
		return resolveAddress(cmd, args[0], strict)
	}
	return pickSession(cmd, "<host>/<session>")
}

func formatBareResolutionError(cmd *cobra.Command, err *engine.BareSessionResolutionError) error {
	switch err.Kind {
	case engine.BareResolutionUnsure:
		return unsureMatch(cmd, err.Ref, err.Matches[0], err.Unanswered)
	case engine.BareResolutionAmbiguous:
		if len(err.Unanswered) > 0 {
			note(cmd, "hosts_unreached", fmt.Sprintf("%s did not answer, so %s as last seen.", joinAnd(err.Unanswered), plural(len(err.Unanswered), "its sessions are", "their sessions are")))
		}
		return ambiguousMatches(cmd, err.Ref, err.Matches)
	default:
		if len(err.Unanswered) > 0 {
			note(cmd, "hosts_unreached", fmt.Sprintf("%s did not answer, so %s as last seen.", joinAnd(err.Unanswered), plural(len(err.Unanswered), "its sessions are", "their sessions are")))
		}
		return noSessionNamed(err.Ref, err.Lists)
	}
}

// noSessionNamed is the error of a bare word that names no session, with
// the sessions it may mean.
func noSessionNamed(word string, lists map[string][]client.Session) error {
	msg := fmt.Sprintf("no session named %q on any host", word)
	if api.LooksLikeID(word) {
		msg = fmt.Sprintf("no session has the ID %q on any host", word)
	}
	addrs, labels := suggestSessions(word, lists)
	return &usageError{
		UserError:   &client.UserError{Msg: msg, Hint: brand.Name + " ls", Code: "session_not_found", Kind: client.KindNotFound},
		suggestions: addrs, labels: labels,
	}
}

// suggestSessions returns at most three sessions of lists that word may
// mean, by a name or an ID within two edits: the address of each, host/ID,
// and its name, which the error shows beside it. A session whose name
// looks like an ID is found by its name here, and reached by its ID.
func suggestSessions(word string, lists map[string][]client.Session) (addrs, labels []string) {
	var things []named
	names := map[string]string{}
	for h, list := range lists {
		for _, s := range list {
			addr, ok := idAddress(h, s.ID)
			if !ok {
				continue
			}
			names[addr] = s.Name
			things = append(things, named{addr, []string{s.Name, s.ID}})
		}
	}
	addrs = suggest(word, things, false)
	for _, a := range addrs {
		labels = append(labels, names[a])
	}
	return addrs, labels
}

// ambiguousMatches is the error of a bare word that names more than one
// session. It lists each full address, and the Try: line holds the first.
func ambiguousMatches(cmd *cobra.Command, word string, matches []engine.BareSessionMatch) error {
	addrs := make([]string, len(matches))
	hosts := map[string]bool{}
	ids := 0
	for i, m := range matches {
		addrs[i] = m.Host.Name + "/" + m.Sess.ID
		hosts[m.Host.Name] = true
		if m.ByID {
			ids++
		}
	}
	what := "match"
	switch ids {
	case 0:
		what = "are named"
	case len(matches):
		what = "have the ID"
	}
	where := ""
	if len(hosts) == 1 {
		where = " on " + matches[0].Host.Name
	}
	return &client.UserError{
		Msg:  fmt.Sprintf("%d sessions %s %q%s: %s", len(matches), what, word, where, strings.Join(addrs, ", ")),
		Hint: tryAddress(cmd, matches[0].Host.Name, matches[0].Sess.ID), Code: "session_ambiguous", Kind: client.KindUsage,
	}
}

// unsureMatch is the error of a command that deletes, when the word names
// one session but a host did not answer. When that host is another, it may
// have a session of the same name. When it is the match's own host, its
// list may be out of date. The Try: line holds the session's host and ID,
// which mean that session alone.
func unsureMatch(cmd *cobra.Command, word string, m engine.BareSessionMatch, unanswered []string) error {
	var others []string
	own := false
	for _, h := range unanswered {
		if h == m.Host.Name {
			own = true
		} else {
			others = append(others, h)
		}
	}
	that := "name"
	if api.LooksLikeID(word) {
		that = "ID"
	}
	var msg string
	switch {
	case own && len(others) == 0:
		msg = fmt.Sprintf("%q is on %s as last seen, but %s did not answer, so its list may be out of date", word, m.Host.Name, m.Host.Name)
	case own:
		msg = fmt.Sprintf("%q is on %s as last seen, but %s did not answer, so the list may be out of date, and another host may have a session of that %s",
			word, m.Host.Name, joinAnd(unanswered), that)
	default:
		msg = fmt.Sprintf("%q is on %s, but %s did not answer, so %s may have a session of that %s too",
			word, m.Host.Name, joinAnd(others), plural(len(others), "it", "they"), that)
	}
	return &client.UserError{Msg: msg, Hint: tryAddress(cmd, m.Host.Name, m.Sess.ID), Code: "session_unsure", Kind: client.KindUsage}
}

// found is the session that an address names, on its host.
type found struct {
	host client.Host
	conn *client.Conn
	s    *client.Session
	list []client.Session
}

// open dials the address's host, finds the session in the host's live
// list within 60 seconds, and runs fn with it and ctx. The live list, not
// the cache, decides which session the address names, and goes to the
// cache. The dial wakes a stopped host, as an attach does, unless ctx says
// not to (client.WithoutWake). A session that is gone is not found, with
// exit code 3. fn sets its own time limits: it may ask a question first.
func (a address) open(ctx context.Context, cmd *cobra.Command, fn func(context.Context, found) error) error {
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	conn, err := client.Dial(cctx, a.host, true)
	if err != nil {
		return err
	}
	defer conn.Close()
	list, err := listSessions(cctx, conn)
	if err != nil {
		return err
	}
	client.StoreFromContext(ctx).RememberLists(map[string]client.HostList{a.host.Name: {Sessions: list, At: time.Now()}})
	s, err := a.find(cmd, list) //nolint:contextcheck // its Try: line parses a command line, which builds the command tree and runs nothing
	if err != nil {
		return err
	}
	return fn(ctx, found{host: a.host, conn: conn, s: s, list: list})
}

// find finds the address's session in list, the host's live list: a known
// ID by its ID alone, and a typed word by an ID, then a name, unless it
// looks like an ID.
func (a address) find(cmd *cobra.Command, list []client.Session) (*client.Session, error) {
	if !a.byID {
		return findIn(cmd, list, a.ref, a.host.Name)
	}
	if s := byID(list, a.ref); s != nil {
		return s, nil
	}
	msg := a.gone
	if msg == "" {
		msg = fmt.Sprintf("the session %s on %s is gone", a.ref, a.host.Name)
	}
	return nil, &client.UserError{Msg: msg, Hint: lsOf(a.host.Name), Code: "session_not_found", Kind: client.KindNotFound}
}

// byID is the session of list with the ID id, or nil. It never matches a
// name.
func byID(list []client.Session, id string) *client.Session {
	for i := range list {
		if list[i].ID == id {
			return &list[i]
		}
	}
	return nil
}

// withSession finds the session that word names, an address, dials its
// host, and runs fn with the session, within 60 seconds.
func withSession(cmd *cobra.Command, word string, fn func(context.Context, client.Host, *client.Conn, *client.Session) error) error {
	a, err := resolveAddress(cmd, word, false)
	if err != nil {
		return err
	}
	return a.open(cmd.Context(), cmd, func(ctx context.Context, f found) error {
		ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		return fn(ctx, f.host, f.conn, f.s)
	})
}

// findIn finds a session of host in list using the shared api.MatchSession
// rule and formats CLI-specific suggestions and Try hints when not found or
// ambiguous.
func findIn(cmd *cobra.Command, list []client.Session, ref, host string) (*client.Session, error) {
	matched, byName, ok := api.MatchSession(list, ref)
	if ok {
		return &matched, nil
	}
	if len(byName) == 0 {
		msg := fmt.Sprintf("no session %q on %s", ref, host)
		if api.LooksLikeID(ref) {
			msg = fmt.Sprintf("no session has the ID %q on %s", ref, host)
		}
		addrs, labels := suggestSessions(ref, map[string][]client.Session{host: list})
		return nil, &usageError{
			UserError:   &client.UserError{Msg: msg, Hint: lsOf(host), Code: "session_not_found", Kind: client.KindNotFound},
			suggestions: addrs, labels: labels,
		}
	}
	addrs := api.SessionAddresses(host, byName)
	return nil, &client.UserError{
		Msg:  fmt.Sprintf("%d sessions are named %q on %s: %s", len(byName), ref, host, strings.Join(addrs, ", ")),
		Hint: tryAddress(cmd, host, byName[0].ID), Code: "session_ambiguous", Kind: client.KindUsage,
	}
}
