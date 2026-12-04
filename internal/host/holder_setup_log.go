package host

import (
	"bytes"
	"encoding/json"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/redact"
)

const (
	maxSetupLineRunes          = 500
	maxSetupPartialBytes       = 8 << 10
	maxGuestSetupLinesPerEvent = 64
	maxGuestSetupEventBytes    = 16 << 10
	maxGuestSetupLineBytes     = 4 << 10
	maxGuestSetupLines         = 1000
	maxGuestSetupBytes         = 256 << 10
	guestSetupFlushInterval    = 60 * time.Millisecond
	oversizedSetupLineNotice   = "[setup line omitted: exceeds redaction limit]"
)

type setupLogSink struct {
	h           *Holder
	guest       bool
	partial     []byte
	oversized   bool
	maxBytes    int64
	secretRules []redact.Rule

	mu         sync.Mutex
	file       *holderLog
	batch      []string
	batchBytes int
	timer      *time.Timer
	lastFlush  time.Time
	bytes      int64
	lines      int
	truncated  bool
	closed     bool
}

func (h *Holder) newSetupLogSink(secretRules []redact.Rule) *setupLogSink {
	s := &setupLogSink{h: h, guest: h.isGuest(), maxBytes: holderLogMax, secretRules: secretRules}
	if s.guest {
		s.maxBytes = maxGuestSetupBytes
		return s
	}
	if err := paths.EnsurePrivateDir(paths.SessionDir(h.id)); err != nil {
		h.log.Warn("setup log dir failed", "err", err)
		return s
	}
	lf, err := openHolderLog(paths.SetupLog(h.id), holderLogMax)
	if err != nil {
		h.log.Warn("setup log open failed", "err", err)
		return s
	}
	s.file = lf
	return s
}

func (s *setupLogSink) write(chunk []byte) {
	for len(chunk) > 0 {
		idx := bytes.IndexByte(chunk, '\n')
		if idx < 0 {
			s.appendPartial(chunk)
			return
		}
		s.appendPartial(chunk[:idx])
		s.flushPartialLine()
		chunk = chunk[idx+1:]
	}
}

func (s *setupLogSink) appendPartial(p []byte) {
	if s.oversized {
		return
	}
	if len(s.partial)+len(p) > maxSetupPartialBytes {
		// Discard oversized logical lines instead of retaining a prefix that
		// could slice across a secret and defeat redaction.
		s.oversized = true
		s.partial = s.partial[:0]
		return
	}
	s.partial = append(s.partial, p...)
}

func (s *setupLogSink) flushPartialLine() {
	if s.oversized {
		s.oversized = false
		s.partial = s.partial[:0]
		s.recordSanitisedLine(oversizedSetupLineNotice)
		return
	}
	if len(s.partial) == 0 {
		return
	}
	raw := string(s.partial)
	s.partial = s.partial[:0]
	s.recordLine(raw)
}

func (s *setupLogSink) recordLine(raw string) {
	trimmed := strings.TrimRight(raw, "\r")
	// Redact before cleaning and truncating (matching bridge_logs.go) so a
	// secret straddling maxSetupLineRunes cannot leak an unmatched prefix.
	redacted, _ := redact.Text([]byte(trimmed), s.secretRules)
	cleaned := api.CleanText(string(redacted), maxSetupLineRunes)
	if strings.TrimSpace(cleaned) == "" {
		return
	}
	s.recordSanitisedLine(cleaned)
}

func (s *setupLogSink) recordSanitisedLine(cleaned string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.truncated {
		return
	}
	if s.guest {
		s.recordGuestLineLocked(cleaned)
		return
	}
	s.recordHostLineLocked(cleaned)
}

func (s *setupLogSink) recordHostLineLocked(line string) {
	if s.file == nil {
		return
	}
	entry := time.Now().UTC().Format(time.RFC3339Nano) + " " + line + "\n"
	if s.bytes+int64(len(entry)) > s.maxBytes {
		s.truncated = true
		notice := time.Now().UTC().Format(time.RFC3339Nano) + " [setup output truncated]\n"
		_, _ = s.file.Write([]byte(notice))
		return
	}
	if n, err := s.file.Write([]byte(entry)); err == nil {
		s.bytes += int64(n)
	}
}

func (s *setupLogSink) recordGuestLineLocked(line string) {
	line, encBytes := capGuestSetupLine(line)
	if s.lines >= maxGuestSetupLines || s.bytes+int64(len(line))+1 > s.maxBytes {
		s.truncated = true
		const notice = "[setup output truncated]"
		noticeBytes := jsonEncodedLineBytes(notice)
		if len(s.batch) >= maxGuestSetupLinesPerEvent || (len(s.batch) > 0 && s.batchBytes+noticeBytes > maxGuestSetupEventBytes) {
			s.flushGuestLocked()
		}
		s.batch = append(s.batch, notice)
		s.batchBytes += noticeBytes
		s.flushGuestLocked()
		return
	}
	if len(s.batch) > 0 && s.batchBytes+encBytes > maxGuestSetupEventBytes {
		s.flushGuestLocked()
	}
	s.lines++
	s.bytes += int64(len(line)) + 1
	s.batch = append(s.batch, line)
	s.batchBytes += encBytes
	if len(s.batch) >= maxGuestSetupLinesPerEvent || s.batchBytes >= maxGuestSetupEventBytes || s.lastFlush.IsZero() || time.Since(s.lastFlush) >= guestSetupFlushInterval {
		s.flushGuestLocked()
		return
	}
	if s.timer == nil {
		s.timer = time.AfterFunc(guestSetupFlushInterval, func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.closed {
				return
			}
			s.flushGuestLocked()
		})
	}
}

func capGuestSetupLine(line string) (string, int) {
	enc := jsonEncodedLineBytes(line)
	if enc <= maxGuestSetupLineBytes {
		return line, enc
	}
	runes := []rune(line)
	lo, hi := 0, len(runes)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if jsonEncodedLineBytes(string(runes[:mid])) <= maxGuestSetupLineBytes {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	trimmed := string(runes[:lo])
	if !utf8.ValidString(trimmed) {
		trimmed = strings.ToValidUTF8(trimmed, "")
	}
	return trimmed, jsonEncodedLineBytes(trimmed)
}

func jsonEncodedLineBytes(line string) int {
	b, err := json.Marshal(line)
	if err != nil {
		return len(line) + 3
	}
	return len(b) + 1 // account for comma separator in JSON array
}

func (s *setupLogSink) flushGuestLocked() {
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	if len(s.batch) == 0 {
		return
	}
	lines := s.batch
	s.batch = nil
	s.batchBytes = 0
	s.lastFlush = time.Now()
	s.h.emitGuestSetupOutput(lines)
}

func (s *setupLogSink) close() {
	if s.oversized || len(s.partial) > 0 {
		s.flushPartialLine()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	if s.guest {
		s.flushGuestLocked()
		return
	}
	if s.file != nil {
		_ = s.file.Close()
		s.file = nil
	}
}
