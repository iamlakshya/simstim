package egress

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/iamlakshya/simstim/internal/api"
)

const maxAuditPathBytes = 256

// auditReadCloser wraps a regular upstream response body, counting bytes
// delivered to the client and invoking onDone once when the body closes.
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

func (s *Server) emitAudit(ev AuditEvent) {
	emitAuditEvent(s.audit, ev)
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

// auditReadWriteCloser wraps a 101 Switching Protocols upstream body while
// preserving io.ReadWriteCloser so reverse proxies can relay WebSocket frames,
// enforcing the per-host upload budget on client writes and recording final
// transferred bytes on close.
type auditReadWriteCloser struct {
	io.ReadWriteCloser
	budget   *UploadBudget
	host     string
	up       atomic.Int64
	down     atomic.Int64
	mu       sync.Mutex
	exceeded bool
	used     int64
	limit    int64
	once     sync.Once
	onDone   func(up, down, used, limit int64, budgetHit bool)
}

func (a *auditReadWriteCloser) Read(p []byte) (int, error) {
	n, err := a.ReadWriteCloser.Read(p)
	if n > 0 {
		a.down.Add(int64(n))
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return n, fmt.Errorf("egress: read upgraded body: %w", err)
	}
	return n, err //nolint:wrapcheck // io.EOF must be returned directly for io.Copy
}

func (a *auditReadWriteCloser) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if a.budget != nil {
		return a.writeWithBudget(p)
	}
	n, err := a.ReadWriteCloser.Write(p)
	if n > 0 {
		a.up.Add(int64(n))
	}
	if err != nil {
		return n, fmt.Errorf("egress: write upgraded body: %w", err)
	}
	return n, nil
}

func (a *auditReadWriteCloser) writeWithBudget(p []byte) (int, error) {
	a.mu.Lock()
	already := a.exceeded
	a.mu.Unlock()
	if already {
		return 0, errUploadBudgetExceeded
	}
	allowed, hit, used, limit := a.budget.Consume(a.host, int64(len(p)))
	var (
		wn   int
		werr error
	)
	if allowed > 0 {
		wn, werr = a.ReadWriteCloser.Write(p[:allowed])
		if wn > 0 {
			a.up.Add(int64(wn))
		}
	}
	if hit {
		a.mu.Lock()
		a.exceeded = true
		a.used = used
		a.limit = limit
		a.mu.Unlock()
		_ = a.ReadWriteCloser.Close()
		return wn, errUploadBudgetExceeded
	}
	if werr != nil {
		return wn, fmt.Errorf("egress: write upgraded body: %w", werr)
	}
	return wn, nil
}

func (a *auditReadWriteCloser) Close() error {
	err := a.ReadWriteCloser.Close()
	a.once.Do(func() {
		a.mu.Lock()
		exceeded, used, limit := a.exceeded, a.used, a.limit
		a.mu.Unlock()
		a.onDone(a.up.Load(), a.down.Load(), used, limit, exceeded)
	})
	if err != nil {
		return fmt.Errorf("egress: close upgraded body: %w", err)
	}
	return nil
}

// AuditEvent is one JSON audit line emitted by the egress process for each
// flow, HTTP request or DNS query (spec 7.2). It aliases api.EgressAuditEvent
// so producer and policy-log decoder share one wire schema.
type AuditEvent = api.EgressAuditEvent

// AuditSink receives audit events produced by the egress server.
type AuditSink func(AuditEvent)

// emitAuditEvent finalises an AuditEvent (schema version and UTC timestamp)
// before handing it to sink so every producer emits uniform records.
func emitAuditEvent(sink AuditSink, ev AuditEvent) {
	if sink == nil {
		return
	}
	ev.V = 1
	if ev.T.IsZero() {
		ev.T = time.Now().UTC()
	}
	sink(ev)
}

// Redactor replaces exposed secret values in audit paths with [NAME] and
// strips query strings, truncating cleanly to 256 bytes.
type Redactor struct {
	mu    sync.RWMutex
	pairs []secretPair
}

type secretPair struct {
	name  string
	value string
}

// NewRedactor builds a Redactor from a map of secret name to secret value.
func NewRedactor(secrets map[string]string) *Redactor {
	r := &Redactor{}
	r.Set(secrets)
	return r
}

// Set replaces the redactor's secret map atomically. Longer values are matched
// first so a shorter secret never splits a longer one.
func (r *Redactor) Set(secrets map[string]string) {
	pairs := make([]secretPair, 0, len(secrets))
	for name, val := range secrets {
		if name == "" || val == "" {
			continue
		}
		pairs = append(pairs, secretPair{name: name, value: val})
	}
	sortSecretPairs(pairs)
	r.mu.Lock()
	r.pairs = pairs
	r.mu.Unlock()
}

// Merge adds or updates secret values in the redactor without removing
// existing entries.
func (r *Redactor) Merge(secrets map[string]string) {
	if r == nil || len(secrets) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	merged := make(map[string]string, len(r.pairs)+len(secrets))
	for _, p := range r.pairs {
		merged[p.name] = p.value
	}
	for name, val := range secrets {
		if name == "" || val == "" {
			continue
		}
		merged[name] = val
	}
	pairs := make([]secretPair, 0, len(merged))
	for name, val := range merged {
		pairs = append(pairs, secretPair{name: name, value: val})
	}
	sortSecretPairs(pairs)
	r.pairs = pairs
}

func sortSecretPairs(pairs []secretPair) {
	slices.SortFunc(pairs, func(a, b secretPair) int {
		if c := cmp.Compare(len(b.value), len(a.value)); c != 0 {
			return c
		}
		return cmp.Compare(a.name, b.name)
	})
}

// Path strips any query string or fragment, replaces every known secret value
// with [NAME], and cuts the result to at most 256 valid UTF-8 bytes.
func (r *Redactor) Path(raw string) string {
	p := raw
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if r != nil {
		r.mu.RLock()
		pairs := r.pairs
		r.mu.RUnlock()
		for _, sp := range pairs {
			if strings.Contains(p, sp.value) {
				p = strings.ReplaceAll(p, sp.value, "["+sp.name+"]")
			}
		}
	}
	return truncateUTF8(p, maxAuditPathBytes)
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
