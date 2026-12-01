package host

import (
	"bufio"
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
	"github.com/iamlakshya/simstim/internal/paths"
)

const (
	eventsLogMaxBytes   = 2 << 20 // 2 MiB before rotating to events.jsonl.1
	defaultEventsLimit  = 100
	maxEventsReadBuffer = 256 << 10
)

var eventsMemMu sync.Mutex

// RecordWatchEvent appends one session or sandbox event to the host's event
// stream (paths.EventsLog) so `events.watch` followers receive it immediately
// without polling (isolation spec 17.6). Errors are ignored so event recording
// never slows or disrupts a running session.
func RecordWatchEvent(ev api.WatchEvent) {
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
		return
	}
	b = append(b, '\n')

	logPath := paths.EventsLog()
	if err := paths.EnsurePrivateDir(filepath.Dir(logPath)); err != nil {
		return
	}
	eventsMemMu.Lock()
	defer eventsMemMu.Unlock()
	unlock := lockEventsFile(paths.EventsLock())
	defer unlock()

	if st, err := os.Stat(logPath); err == nil && st.Size()+int64(len(b)) > eventsLogMaxBytes {
		_ = os.Rename(logPath, logPath+".1")
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(b)
	_ = f.Close()
}

// ReadWatchEvents returns up to limit recent events from the host's event
// stream, filtered to sessionID when non-empty. Non-absence open or read
// errors are returned, while lines larger than maxEventsReadBuffer are skipped
// so newer events are never truncated.
func ReadWatchEvents(sessionID string, limit int) ([]api.WatchEvent, error) {
	if limit <= 0 {
		limit = defaultEventsLimit
	}
	logPath := paths.EventsLog()
	var all []api.WatchEvent
	for _, p := range []string{logPath + ".1", logPath} {
		evs, err := readEventsFile(p, sessionID)
		if err != nil {
			return nil, err
		}
		all = append(all, evs...)
	}
	if len(all) > limit {
		all = all[len(all)-limit:]
	}
	return all, nil
}

func readEventsFile(path, sessionID string) ([]api.WatchEvent, error) {
	f, err := diag.OpenPlain(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read events log %s: %w", path, err)
	}
	defer f.Close()
	var out []api.WatchEvent
	r := bufio.NewReaderSize(f, 64<<10)
	for {
		line, _, oversized, rawLen, rerr := readBoundedLine(r, maxEventsReadBuffer)
		if rawLen > 0 && !oversized {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				var ev api.WatchEvent
				if json.Unmarshal(trimmed, &ev) == nil {
					if sessionID == "" || ev.Session == sessionID {
						out = append(out, ev)
					}
				}
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			return nil, fmt.Errorf("scan events log %s: %w", path, rerr)
		}
	}
	return out, nil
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
