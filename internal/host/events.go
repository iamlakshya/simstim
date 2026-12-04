package host

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/diag"
	"github.com/iamlakshya/simstim/internal/filelock"
	"github.com/iamlakshya/simstim/internal/paths"
)

const (
	eventsLogMaxBytes     = 2 << 20 // 2 MiB before rotating to events.jsonl.1
	maxEventsFileBytes    = 4 << 20 // 4 MiB read cap per events file
	defaultEventsLimit    = 100
	maxEventsLimit        = 5000
	maxEventsReadBuffer   = 256 << 10
	defaultEventsLockWait = 2 * time.Second
)

var eventsMemMu sync.Mutex

// RecordWatchEvent appends one session or sandbox event to the host's event
// stream (paths.EventsLog) so `events.watch` followers receive it immediately
// without polling (isolation spec 17.6). Lock or write failures are reported to
// stderr and skipped rather than writing unlocked or stalling a session.
func RecordWatchEvent(ev api.WatchEvent) {
	if err := recordWatchEvent(ev, defaultEventsLockWait); err != nil {
		fmt.Fprintf(os.Stderr, "watch event write failed for session %s (%s): %v\n", ev.Session, ev.Event, err)
	}
}

func recordWatchEvent(ev api.WatchEvent, lockWait time.Duration) error {
	ev.V = 1
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	} else {
		ev.Time = ev.Time.UTC()
	}
	if ev.Host == "" {
		ev.Host, _ = os.Hostname()
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("encode watch event: %w", err)
	}
	b = append(b, '\n')

	logPath := paths.EventsLog()
	if err := paths.EnsurePrivateDir(filepath.Dir(logPath)); err != nil {
		return fmt.Errorf("ensure events directory: %w", err)
	}
	eventsMemMu.Lock()
	defer eventsMemMu.Unlock()
	unlock, err := filelock.Lock(paths.EventsLock(), lockWait, true)
	if err != nil {
		return fmt.Errorf("acquire events lock: %w", err)
	}
	defer unlock()

	if st, err := os.Stat(logPath); err == nil && st.Size()+int64(len(b)) > eventsLogMaxBytes {
		if rerr := os.Rename(logPath, logPath+".1"); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return fmt.Errorf("rotate events log: %w", rerr)
		}
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open events log: %w", err)
	}
	_, writeErr := f.Write(b)
	closeErr := f.Close()
	if writeErr != nil {
		return fmt.Errorf("write events log: %w", writeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close events log: %w", closeErr)
	}
	return nil
}

// ReadWatchEvents returns up to limit recent events from the host's event
// stream, filtered to sessionID when non-empty. Each file is capped to the
// newest maxEventsFileBytes and only up to limit matching events are buffered.
// Non-absence open or read errors are returned, while lines larger than
// maxEventsReadBuffer are skipped so newer events are never truncated.
func ReadWatchEvents(sessionID string, limit int) ([]api.WatchEvent, error) {
	if limit <= 0 {
		limit = defaultEventsLimit
	}
	if limit > maxEventsLimit {
		limit = maxEventsLimit
	}
	logPath := paths.EventsLog()
	ring := tailRing[api.WatchEvent]{limit: limit}
	for _, p := range []string{logPath + ".1", logPath} {
		if err := readEventsFile(p, sessionID, &ring); err != nil {
			return nil, err
		}
	}
	return ring.entries(), nil
}

func readEventsFile(path, sessionID string, ring *tailRing[api.WatchEvent]) error {
	f, err := diag.OpenPlain(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read events log %s: %w", path, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat events log %s: %w", path, err)
	}
	r, _, done, err := openBoundedTailReader(f, fi.Size(), maxEventsFileBytes, maxEventsReadBuffer, "events log "+path)
	if err != nil {
		return err
	}
	if done {
		return nil
	}
	for {
		line, _, oversized, rawLen, rerr := readBoundedLine(r, maxEventsReadBuffer)
		if rawLen > 0 && !oversized {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				var ev api.WatchEvent
				if json.Unmarshal(trimmed, &ev) == nil {
					if sessionID == "" || ev.Session == sessionID {
						ring.push(ev)
					}
				}
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			return fmt.Errorf("scan events log %s: %w", path, rerr)
		}
	}
	return nil
}

// recordHolderStateEvent queues a state_changed event for an unwalled holder.
// Caller holds h.mu; the event is flushed outside h.mu.
func (h *Holder) recordHolderStateEvent(prev, next, reason string) {
	if h.isGuest() || prev == next {
		return
	}
	h.queueWatchEvent(api.WatchEvent{
		Event:   api.EventStateChanged,
		Session: h.id,
		Name:    h.m.Name,
		Agent:   h.m.Agent.Kind,
		State:   next,
		Prev:    prev,
		Reason:  reason,
	})
}

// recordHolderAlertEvent queues needs_input, turn_done or oom for an unwalled
// holder. Caller holds h.mu; the event is flushed outside h.mu.
func (h *Holder) recordHolderAlertEvent(kind, detail string, code *int, sig string, oom bool, turn time.Duration) {
	if h.isGuest() {
		return
	}
	ev := api.WatchEvent{
		Event:    kind,
		Session:  h.id,
		Name:     h.m.Name,
		Agent:    h.m.Agent.Kind,
		Detail:   detail,
		ExitCode: code,
		Signal:   sig,
		OOM:      oom,
		TurnMS:   turn.Milliseconds(),
	}
	if oom {
		if kind == api.EventOOM {
			ev.Reason = oomChildReason
		} else {
			ev.Reason = "oom"
		}
	}
	h.queueWatchEvent(ev)
}

// recordHolderEndedEvent records ended for an unwalled holder after its final
// manifest save, unless the holder was stopped by a kill/delete request.
func (h *Holder) recordHolderEndedEvent(m Manifest, killed bool, code *int, sig string, oom bool) {
	if h.isGuest() || killed {
		return
	}
	ev := api.WatchEvent{
		Event:    api.EventEnded,
		Session:  h.id,
		Name:     m.Name,
		Agent:    m.Agent.Kind,
		State:    m.Status.State,
		ExitCode: code,
		Signal:   sig,
		OOM:      oom,
	}
	if oom {
		ev.Reason = "oom"
	}
	RecordWatchEvent(ev)
}
