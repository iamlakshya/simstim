package diag

import (
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// DefaultRingCap is the number of recent debug records kept in memory by the
// client's flight recorder.
const DefaultRingCap = 64

// maxRingFieldBytes caps text fields stored in a Ring so memory stays strictly
// bounded even if a caller logs a long error message.
const maxRingFieldBytes = 512

// Ring is a bounded, thread-safe in-memory circular buffer of recent debug
// records. It performs no disk I/O and starts no goroutines.
type Ring struct {
	mu    sync.Mutex
	buf   []Record
	start int
	count int
}

// NewRing returns a Ring holding at most capacity records. A non-positive
// capacity uses DefaultRingCap.
func NewRing(capacity int) *Ring {
	if capacity <= 0 {
		capacity = DefaultRingCap
	}
	return &Ring{buf: make([]Record, capacity)}
}

// Add appends r to the ring, overwriting the oldest record when full.
func (r *Ring) Add(rec Record) {
	if r == nil {
		return
	}
	if rec.T == 0 {
		rec.T = Now()
	}
	rec.Text = boundRingField(rec.Text)
	rec.Reason = boundRingField(rec.Reason)
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.buf) == 0 {
		return
	}
	if r.count < len(r.buf) {
		r.buf[(r.start+r.count)%len(r.buf)] = rec
		r.count++
		return
	}
	r.buf[r.start] = rec
	r.start = (r.start + 1) % len(r.buf)
}

// Last returns up to n most recent records in chronological order (oldest
// first). A non-positive n returns all retained records.
func (r *Ring) Last(n int) []Record {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.count == 0 {
		return nil
	}
	take := r.count
	if n > 0 && n < take {
		take = n
	}
	skip := r.count - take
	out := make([]Record, take)
	for i := range take {
		out[i] = r.buf[(r.start+skip+i)%len(r.buf)]
	}
	return out
}

// Reset clears all records from the ring.
func (r *Ring) Reset() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	clear(r.buf)
	r.start = 0
	r.count = 0
}

// Len returns how many records are currently retained.
func (r *Ring) Len() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.count
}

func boundRingField(s string) string {
	if len(s) <= maxRingFieldBytes {
		return s
	}
	cut := maxRingFieldBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// FormatRecord formats one Record as a compact single line relative to origin
// (the monotonic timestamp of the first displayed record).
func FormatRecord(r Record, origin int64) string {
	offset := 0.0
	if origin > 0 && r.T >= origin {
		offset = float64(r.T-origin) / float64(time.Second)
	}
	tag := r.Cat
	if tag == "" {
		tag = strings.ToLower(r.Level)
	}
	if tag == "" {
		tag = "debug"
	}
	var parts []string
	if r.Ev != "" && r.Ev != EvLog {
		parts = append(parts, r.Ev)
	}
	if r.Op != "" {
		parts = append(parts, "op="+r.Op)
	}
	if r.Text != "" {
		parts = append(parts, r.Text)
	}
	if r.Dur > 0 {
		parts = append(parts, "dur="+formatDurNS(r.Dur))
	}
	if r.Reason != "" {
		parts = append(parts, "reason="+r.Reason)
	}
	if len(parts) == 0 && r.Ev != "" {
		parts = append(parts, r.Ev)
	}
	return fmt.Sprintf("+%.3fs %-6s %s", offset, tag, strings.Join(parts, " "))
}

func formatDurNS(ns int64) string {
	d := time.Duration(ns)
	switch {
	case d >= time.Second:
		return d.Round(time.Millisecond).String()
	case d >= time.Millisecond:
		return d.Round(100 * time.Microsecond).String()
	default:
		return d.Round(time.Microsecond).String()
	}
}
