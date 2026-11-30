package engine

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

type openedSession struct {
	host    client.Host
	conn    SessionConn
	session client.Session
}

func (e *Engine) openSession(ctx context.Context, rawRef string, allowWake bool) (openedSession, error) {
	ref := strings.TrimSpace(rawRef)
	if ref == "" {
		return openedSession{}, &Error{
			Code:    "missing_arg",
			Kind:    client.KindUsage,
			Message: "session is required",
			Try:     Try{Text: "Pass <host>/<session> or a unique session name."},
		}
	}
	if ref == "-" {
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
	}
	if hostName, sessRef, ok := strings.Cut(ref, "/"); ok {
		if strings.TrimSpace(hostName) == "" || strings.TrimSpace(sessRef) == "" {
			return openedSession{}, &Error{
				Code:    "bad_address",
				Kind:    client.KindUsage,
				Message: fmt.Sprintf("%q is not a valid <host>/<session> address", ref),
				Try:     Try{Text: "Pass <host>/<session>, for example my-vps/app."},
			}
		}
		return e.openSessionOnHost(ctx, hostName, sessRef, allowWake)
	}
	return e.openBareSession(ctx, ref, allowWake)
}

func (e *Engine) openSessionOnHost(ctx context.Context, hostName, sessRef string, allowWake bool) (openedSession, error) {
	h, err := e.store.FindHost(hostName)
	if err != nil {
		return openedSession{}, FromError(err)
	}
	dialCtx := ctx
	if !allowWake {
		dialCtx = client.WithoutWake(ctx)
	}
	conn, err := e.dialSession(dialCtx, h, false)
	if err != nil {
		return openedSession{}, FromError(err)
	}
	lister, ok := conn.(sessionLister)
	if !ok {
		conn.Close()
		return openedSession{}, &Error{
			Code:    "unsupported",
			Kind:    client.KindFailed,
			Message: "host connection does not support listing sessions",
			Try:     Try{Text: "Run against a live host helper connection."},
		}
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

func (e *Engine) findBareMatchesOnHost(ctx context.Context, host client.Host, ref string) ([]bareSessionMatch, error) {
	hctx, cancel := context.WithTimeout(client.WithoutWake(ctx), defaultListTimeout)
	defer cancel()
	conn, err := e.dialSession(hctx, host, false)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	lister, ok := conn.(sessionLister)
	if !ok {
		return nil, nil
	}
	list, err := lister.Sessions(hctx)
	if err != nil {
		return nil, err
	}
	idOnly := api.LooksLikeID(ref)
	var out []bareSessionMatch
	for _, s := range list {
		if s.ID == ref || (!idOnly && s.Name == ref) {
			out = append(out, bareSessionMatch{host: host, sess: s})
		}
	}
	return out, nil
}

func (e *Engine) openBareSession(ctx context.Context, ref string, allowWake bool) (openedSession, error) {
	hosts, err := e.store.LoadHosts()
	if err != nil {
		return openedSession{}, FromError(err)
	}
	if len(hosts) == 0 {
		return openedSession{}, &Error{
			Code:    "no_hosts",
			Kind:    client.KindNotFound,
			Message: "no hosts yet",
			Try:     Try{Action: "host add", Args: []string{"<name>"}},
		}
	}
	var (
		mu       sync.Mutex
		matches  []bareSessionMatch
		firstErr error
		answered int
		wg       sync.WaitGroup
	)
	for _, h := range hosts {
		wg.Add(1)
		go func(host client.Host) {
			defer wg.Done()
			found, ferr := e.findBareMatchesOnHost(ctx, host, ref)
			mu.Lock()
			defer mu.Unlock()
			if ferr != nil {
				if firstErr == nil {
					firstErr = ferr
				}
				return
			}
			answered++
			matches = append(matches, found...)
		}(h)
	}
	wg.Wait()
	if answered == 0 && firstErr != nil {
		return openedSession{}, FromError(firstErr)
	}
	switch len(matches) {
	case 0:
		return openedSession{}, &Error{
			Code:    "session_not_found",
			Kind:    client.KindNotFound,
			Message: fmt.Sprintf("no session %q on any saved host", ref),
			Try:     Try{Action: "ls"},
		}
	case 1:
		return e.openSessionOnHost(ctx, matches[0].host.Name, matches[0].sess.ID, allowWake)
	default:
		addrs := make([]string, len(matches))
		for i, m := range matches {
			addrs[i] = m.host.Name + "/" + m.sess.ID
		}
		return openedSession{}, &Error{
			Code:    "session_ambiguous",
			Kind:    client.KindUsage,
			Message: fmt.Sprintf("%d sessions match %q: %s", len(matches), ref, strings.Join(addrs, ", ")),
			Try:     Try{Text: "Specify the full address, for example " + addrs[0] + "."},
		}
	}
}

func findSessionInList(list []client.Session, ref, host string) (client.Session, error) {
	idOnly := api.LooksLikeID(ref)
	var byName []client.Session
	for _, s := range list {
		if s.ID == ref {
			return s, nil
		}
		if !idOnly && s.Name == ref {
			byName = append(byName, s)
		}
	}
	switch len(byName) {
	case 1:
		return byName[0], nil
	case 0:
		msg := fmt.Sprintf("no session %q on %s", ref, host)
		if idOnly {
			msg = fmt.Sprintf("no session has the ID %q on %s", ref, host)
		}
		return client.Session{}, &Error{
			Code:    "session_not_found",
			Kind:    client.KindNotFound,
			Message: msg,
			Try:     Try{Action: "ls", Args: []string{client.ShellQuote(host)}},
		}
	default:
		addrs := make([]string, len(byName))
		for i, s := range byName {
			addrs[i] = host + "/" + s.ID
		}
		return client.Session{}, &Error{
			Code:    "session_ambiguous",
			Kind:    client.KindUsage,
			Message: fmt.Sprintf("%d sessions are named %q on %s: %s", len(byName), ref, host, strings.Join(addrs, ", ")),
			Try:     Try{Text: "Use the immutable address, for example " + brand.Name + " show " + addrs[0] + "."},
		}
	}
}

func hasFeature(conn SessionConn, feature string) bool {
	if fc, ok := conn.(featureChecker); ok {
		return fc.HasFeature(feature)
	}
	return true
}

func (e *Engine) renderPlainScreen(data []byte, cols, rows int) []string {
	if e.renderScreen != nil {
		return e.renderScreen(data, cols, rows)
	}
	return renderPlainScreenFallback(data)
}

func renderPlainScreenFallback(data []byte) []string {
	clean := stripANSIFallback(data)
	clean = strings.ReplaceAll(clean, "\r\n", "\n")
	clean = strings.ReplaceAll(clean, "\r", "\n")
	rawLines := strings.Split(clean, "\n")
	lines := make([]string, len(rawLines))
	for i, line := range rawLines {
		lines[i] = strings.TrimRight(api.CleanText(line, len(line)+1), " ")
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

func stripANSIFallback(data []byte) string {
	var b strings.Builder
	b.Grow(len(data))
	for i := 0; i < len(data); {
		if data[i] != 0x1b {
			b.WriteByte(data[i])
			i++
			continue
		}
		i++
		if i >= len(data) {
			break
		}
		switch data[i] {
		case '[':
			i++
			for i < len(data) && (data[i] < 0x40 || data[i] > 0x7e) {
				i++
			}
			if i < len(data) {
				i++
			}
		case ']':
			i++
			for i < len(data) {
				if data[i] == 0x07 {
					i++
					break
				}
				if data[i] == 0x1b && i+1 < len(data) && data[i+1] == '\\' {
					i += 2
					break
				}
				i++
			}
		default:
			i++
		}
	}
	return b.String()
}
