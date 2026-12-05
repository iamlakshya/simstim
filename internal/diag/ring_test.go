package diag

import (
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestRingBoundedAndOrder(t *testing.T) {
	r := NewRing(3)
	for i := range 5 {
		r.Add(Record{T: int64(i+1) * int64(time.Millisecond), Cat: CatNet, Ev: "request", Op: string(rune('a' + i))})
	}
	if r.Len() != 3 {
		t.Fatalf("Len() = %d, want 3", r.Len())
	}
	got := r.Last(10)
	if len(got) != 3 || got[0].Op != "c" || got[1].Op != "d" || got[2].Op != "e" {
		t.Fatalf("Last(10) = %+v, want ops c, d, e", got)
	}
	last2 := r.Last(2)
	if len(last2) != 2 || last2[0].Op != "d" || last2[1].Op != "e" {
		t.Fatalf("Last(2) = %+v, want ops d, e", last2)
	}
	r.Add(Record{Ev: EvLog, Text: strings.Repeat("x", maxRingFieldBytes+100)})
	newest := r.Last(1)[0]
	if len(newest.Text) != maxRingFieldBytes+3 || !strings.HasSuffix(newest.Text, "...") {
		t.Errorf("long text not bounded: len=%d", len(newest.Text))
	}
	r.Reset()
	if r.Len() != 0 || len(r.Last(5)) != 0 {
		t.Errorf("after Reset: len=%d last=%v", r.Len(), r.Last(5))
	}
}

func TestRingConcurrent(t *testing.T) {
	r := NewRing(16)
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 50 {
				r.Add(Record{Cat: CatNet, Ev: "request", Op: "op", N: id*100 + i})
				_ = r.Last(8)
			}
		}(g)
	}
	wg.Wait()
	if r.Len() != 16 {
		t.Errorf("Len() = %d, want 16", r.Len())
	}
}

func TestLinesWithRingRecordsWithoutFile(t *testing.T) {
	ring := NewRing(8)
	lines := NewLinesWithRing(ring)
	logger := slog.New(lines)

	// Without any file attached, log lines still land in the in-memory ring,
	// and api.Secret is formatted as [redacted].
	logger.Debug("dialing host", CatKey, CatNet, "host", "box", "tok", api.Secret("super-secret"))
	recs := ring.Last(4)
	if len(recs) != 1 {
		t.Fatalf("ring records = %d, want 1", len(recs))
	}
	if recs[0].Cat != CatNet || recs[0].Ev != EvLog || !strings.Contains(recs[0].Text, "dialing host") {
		t.Errorf("unexpected record: %+v", recs[0])
	}
	if strings.Contains(recs[0].Text, "super-secret") || !strings.Contains(recs[0].Text, "[redacted]") {
		t.Errorf("secret not redacted in ring: %q", recs[0].Text)
	}

	// Attaching a file writes to both file and ring, respecting file categories.
	f, err := Open(filepath.Join(t.TempDir(), "trace.jsonl"), 0)
	if err != nil {
		t.Fatal(err)
	}
	f.SetCats(CatsOf([]string{CatAttach}))
	lines.SetFile(f)
	logger.Warn("net warning", CatKey, CatNet)
	lines.SetFile(nil)
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if ring.Len() != 2 {
		t.Errorf("ring len after file-filtered category = %d, want 2", ring.Len())
	}
}

func TestFormatRecord(t *testing.T) {
	origin := int64(10 * time.Second)
	got := FormatRecord(Record{
		T:      origin + 125*int64(time.Millisecond),
		Cat:    CatNet,
		Ev:     "request",
		Op:     "doctor",
		Dur:    int64(12 * time.Millisecond),
		Reason: "closed",
	}, origin)
	for _, want := range []string{"+0.125s", "net", "request", "op=doctor", "dur=12ms", "reason=closed"} {
		if !strings.Contains(got, want) {
			t.Errorf("FormatRecord = %q, missing %q", got, want)
		}
	}
}

func TestBoundRingFieldPreservesUTF8Boundaries(t *testing.T) {
	// Place a 2-byte UTF-8 rune ('é') straddling byte index maxRingFieldBytes.
	in := strings.Repeat("a", maxRingFieldBytes-1) + "ééé"
	r := NewRing(4)
	r.Add(Record{Ev: EvLog, Text: in})
	got := r.Last(1)[0].Text
	if !utf8.ValidString(got) {
		t.Fatalf("boundRingField produced invalid UTF-8: %q", got)
	}
	if !strings.HasSuffix(got, "...") || len(got) > maxRingFieldBytes+3 {
		t.Fatalf("unexpected bounded text: len=%d got=%q", len(got), got)
	}
}
