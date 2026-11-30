package egress

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

type noopLogger struct{}

func (noopLogger) Printf(string, ...any) {}

func (s *Server) emitAudit(ev AuditEvent) {
	if s.audit == nil {
		return
	}
	ev.V = 1
	if ev.T.IsZero() {
		ev.T = time.Now().UTC()
	}
	s.audit(ev)
}

func (s *Server) denyBody(host string, port int, dec Decision) string {
	if dec.Why != "" && (dec.Rule == "range" || (len(dec.Rule) >= len("gateway:") && dec.Rule[:len("gateway:")] == "gateway:")) {
		return dec.Why
	}
	return s.Engine.DenyHint(host, port)
}

func auditDecision(d Decision) string {
	if d.Action != ActionAllow {
		return string(ActionDeny)
	}
	if d.Rule == "unknown:allow" {
		return "allow-unknown"
	}
	return string(ActionAllow)
}

type auditReadCloser struct {
	io.ReadCloser
	down   int64
	once   sync.Once
	onDone func(int64)
}

func (a *auditReadCloser) Read(p []byte) (int, error) {
	n, err := a.ReadCloser.Read(p)
	a.down += int64(n)
	if err != nil && !errors.Is(err, io.EOF) {
		return n, fmt.Errorf("egress: read upstream body: %w", err)
	}
	return n, err //nolint:wrapcheck // io.EOF must be returned directly for io.Copy
}

func (a *auditReadCloser) Close() error {
	err := a.ReadCloser.Close()
	a.once.Do(func() { a.onDone(a.down) })
	if err != nil {
		return fmt.Errorf("egress: close upstream body: %w", err)
	}
	return nil
}

func parseConnectAuthority(authority string) (string, int, error) {
	h, p, err := net.SplitHostPort(authority)
	if err != nil {
		return "", 0, fmt.Errorf("egress: CONNECT target %q must be host:port. Try: pass host:port", authority)
	}
	port, err := parsePort(p)
	if err != nil {
		return "", 0, err
	}
	norm, err := normalizeHost(h)
	if err != nil {
		return "", 0, err
	}
	return norm, port, nil
}

func parseURLHostPort(hostport, scheme string) (string, int, error) {
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		port, err := parsePort(p)
		if err != nil {
			return "", 0, err
		}
		norm, err := normalizeHost(h)
		return norm, port, err
	}
	port := 80
	if scheme == "https" {
		port = 443
	}
	norm, err := normalizeHost(hostport)
	return norm, port, err
}

func errHTTPStatus(err error) (int, string) {
	var refused *RefusedAddrError
	if errors.As(err, &refused) {
		return http.StatusForbidden, string(ActionDeny)
	}
	return http.StatusBadGateway, "error"
}

func textResponse(req *http.Request, status int, body string) *http.Response {
	protoMajor, protoMinor := 1, 1
	if req != nil && req.ProtoMajor > 0 {
		protoMajor, protoMinor = req.ProtoMajor, req.ProtoMinor
	}
	return &http.Response{
		StatusCode:    status,
		Status:        strconv.Itoa(status) + " " + http.StatusText(status),
		Proto:         fmt.Sprintf("HTTP/%d.%d", protoMajor, protoMinor),
		ProtoMajor:    protoMajor,
		ProtoMinor:    protoMinor,
		Header:        http.Header{"Content-Type": []string{"text/plain; charset=utf-8"}},
		Body:          io.NopCloser(bytes.NewBufferString(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}
