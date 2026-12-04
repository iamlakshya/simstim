package alerts

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestLogTurnsOver(t *testing.T) {
	dir := t.TempDir()
	l := &DeliveryLog{Path: filepath.Join(dir, "alerts.log"), Lock: filepath.Join(dir, "lock"), Max: 1000}
	for i := range 30 {
		if err := l.Append(api.AlertLogEntry{Time: time.Unix(int64(i), 0).UTC(), Event: Failed, Session: fmt.Sprintf("s%02d", i), OK: true}); err != nil {
			t.Fatal(err)
		}
	}
	st, err := os.Stat(l.Path)
	if err != nil || st.Size() > 1000 {
		t.Fatalf("the log is %d bytes, over its limit (%v)", st.Size(), err)
	}
	if _, err := os.Stat(l.Path + ".1"); err != nil {
		t.Fatalf("the log did not turn over: %v", err)
	}
	last, err := l.Tail(3)
	if err != nil || len(last) != 3 || last[2].Session != "s29" || last[0].Session != "s27" {
		t.Errorf("Tail(3) = %+v, %v", last, err)
	}
	// Tail reaches into the turned-over file when it must.
	cur, _ := readLog(l.Path)
	more, err := l.Tail(len(cur) + 2)
	if err != nil || len(more) != len(cur)+2 || more[len(more)-1].Session != "s29" {
		t.Errorf("Tail across files = %d entries, %v", len(more), err)
	}
	if none, _ := (&DeliveryLog{Path: filepath.Join(dir, "missing")}).Tail(5); len(none) != 0 {
		t.Error("a missing log has entries")
	}
}

func TestFileLimiter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rate")
	l := &FileLimiter{Path: path, Max: 3, Window: time.Minute}
	now := time.Date(2026, 10, 15, 10, 0, 0, 0, time.UTC)
	for i := range 3 {
		if !l.Allow(now) {
			t.Fatalf("event %d refused", i+1)
		}
	}
	if l.Allow(now.Add(30 * time.Second)) {
		t.Error("a fourth event within a minute was allowed")
	}
	if !l.Allow(now.Add(61 * time.Second)) {
		t.Error("the window did not move on")
	}
	// Another holder (another limiter on the same file) sees the same count.
	if (&FileLimiter{Path: path, Max: 1, Window: time.Minute}).Allow(now.Add(62 * time.Second)) {
		t.Error("a second limiter did not see the shared count")
	}
}

func TestFileLimiterConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rate")
	now := time.Now()
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if (&FileLimiter{Path: path, Max: HostLimit, Window: time.Minute}).Allow(now) {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := allowed.Load(); n != HostLimit {
		t.Errorf("%d events allowed at once, want %d", n, HostLimit)
	}
}

func TestFileLimiterFailsOpen(t *testing.T) {
	l := NewFileLimiter(filepath.Join(t.TempDir(), "no", "such", "dir", "rate"))
	if !l.Allow(time.Now()) {
		t.Error("an unusable count file stopped an alert")
	}
}

func TestDeliveryLogTailNoDuplicatesAcrossConcurrentRotation(t *testing.T) {
	dir := t.TempDir()
	l := &DeliveryLog{Path: filepath.Join(dir, "alerts.log"), Lock: filepath.Join(dir, "lock"), Max: 250}

	deadline := time.Now().Add(30 * time.Second)
	cancelWriter := make(chan struct{})
	writerDone := make(chan struct{})
	var writerErr error
	go func() {
		defer close(writerDone)
		for i := range 200 {
			entry := api.AlertLogEntry{
				Time:    time.Unix(int64(i+1), 0).UTC(),
				Event:   Failed,
				Session: fmt.Sprintf("s%03d", i),
				OK:      true,
			}
			for {
				select {
				case <-cancelWriter:
					return
				default:
				}
				err := l.Append(entry)
				if err == nil {
					break
				}
				if errors.Is(err, context.DeadlineExceeded) && time.Now().Before(deadline) {
					continue
				}
				writerErr = fmt.Errorf("Append(%d): %w", i, err)
				return
			}
		}
	}()
	defer func() {
		close(cancelWriter)
		<-writerDone
	}()

	var dupes int
	for {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for concurrent rotation writer to finish")
		}
		entries, err := l.Tail(15)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				continue
			}
			t.Fatalf("Tail: %v", err)
		}
		seen := make(map[string]bool, len(entries))
		for _, e := range entries {
			if seen[e.Session] {
				dupes++
				break
			}
			seen[e.Session] = true
		}
		select {
		case <-writerDone:
			if writerErr != nil {
				t.Fatal(writerErr)
			}
			if dupes > 0 {
				t.Fatalf("Tail observed duplicated entries across rotation %d times", dupes)
			}
			return
		default:
		}
	}
}

func TestReadLogReturnsScannerAndSizeErrors(t *testing.T) {
	dir := t.TempDir()
	longLine := filepath.Join(dir, "long.log")
	if err := os.WriteFile(longLine, append(bytes.Repeat([]byte("a"), (1<<20)+128), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readLog(longLine); err == nil {
		t.Fatal("readLog ignored line exceeding bufio.Scanner max token size")
	}
	oversized := filepath.Join(dir, "oversized.log")
	if err := os.WriteFile(oversized, bytes.Repeat([]byte("{}\n"), 200), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBoundedLogBytes(oversized, 128); err == nil {
		t.Fatal("readBoundedLogBytes did not reject file exceeding maxBytes")
	}
}
