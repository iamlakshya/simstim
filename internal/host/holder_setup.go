package host

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/iamlakshya/simstim/internal/alerts"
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
	setupOutputDrainGrace      = time.Second
)

// holderSetup holds the status and output pipe state for a setup or resume
// hook running before the agent in startArgvWithPipes.
type holderSetup struct {
	statusR     *os.File
	outR        *os.File
	hook        string
	kind        string
	done        chan struct{}
	secretRules []redact.Rule
}

// prepareStartCommand builds the command argv and optional status (fd 3) and
// setup-output (fd 4) pipes when a setup or resume hook runs before the agent.
// The caller must close the returned write pipes after cmd.Start (and call
// closeSetupReaders on error).
func (h *Holder) prepareStartCommand(m *Manifest) (argv []string, statusW, outW *os.File) {
	hook := m.RunHook
	m.RunHook = ""
	if hook == "" {
		return startArgv(m.Agent.Argv, "", nil, h.notes), nil, nil
	}
	kind, vars := holderHookVars(m, h.guest)
	sr, sw, err := os.Pipe()
	if err != nil {
		h.log.Warn("setup status pipe failed", "err", err)
		return startArgv(m.Agent.Argv, hook, vars, h.notes), nil, nil
	}
	or, ow, outErr := os.Pipe()
	if outErr != nil {
		h.log.Warn("setup output pipe failed", "err", outErr)
		or, ow = nil, nil
	}
	h.setup.statusR = sr
	h.setup.outR = or
	h.setup.hook = hook
	h.setup.kind = kind
	return startArgvWithPipes(m.Agent.Argv, hook, vars, h.notes, true, ow != nil), sw, ow
}

func holderHookVars(m *Manifest, g *guestConfig) (kind string, vars []string) {
	if g != nil {
		kind = g.runHookKind
		if kind == "" {
			kind = "setup"
		}
		return kind, hookVarsFor(m, kind, g.worktreeNew)
	}
	resuming := wasRestored(m) || wasResumed(m)
	kind = "setup"
	if resuming {
		kind = "resume"
	}
	return kind, hookVars(m, resuming)
}

func (h *Holder) captureSetupSecrets() {
	if h.setup.outR == nil || len(h.secretEnv) == 0 {
		return
	}
	vals := make([]string, 0, len(h.secretEnv))
	for _, kv := range h.secretEnv {
		if _, v, ok := strings.Cut(kv, "="); ok && v != "" {
			vals = append(vals, v)
		}
	}
	h.setup.secretRules = redact.BuildRules(vals, redact.Placeholder)
	clear(vals)
}

func (h *Holder) closeSetupReaders() {
	closeFile(h.setup.statusR)
	closeFile(h.setup.outR)
	h.setup.statusR = nil
	h.setup.outR = nil
	redact.ClearRules(h.setup.secretRules)
	h.setup.secretRules = nil
}

func (h *Holder) abortSetupPipes(statusW, outW *os.File) {
	closeFile(statusW)
	closeFile(outW)
	h.closeSetupReaders()
}

func attachSetupPipes(cmd *exec.Cmd, statusW, outW *os.File) {
	if statusW == nil {
		return
	}
	if outW != nil {
		cmd.ExtraFiles = []*os.File{statusW, outW}
		return
	}
	cmd.ExtraFiles = []*os.File{statusW}
}

func closeFile(f *os.File) {
	if f != nil {
		_ = f.Close()
	}
}

// startSetupWatch begins reading the setup/resume hook's output and exit code
// from the pipes created in prepareStartCommand. Must be called after
// startAlerts and emitGuestStart so events are never dropped or delivered
// before startup.
func (h *Holder) startSetupWatch() {
	sr, or := h.setup.statusR, h.setup.outR
	rules := h.setup.secretRules
	h.setup.secretRules = nil
	if sr == nil && or == nil {
		redact.ClearRules(rules)
		return
	}
	hook, kind := h.setup.hook, h.setup.kind
	h.setup.statusR, h.setup.outR = nil, nil
	done := make(chan struct{})
	h.setup.done = done
	go h.watchSetup(sr, or, hook, kind, rules, done)
}

// waitSetupWatch waits for the setup goroutines to finish draining setup
// output and emitting setup_done / setup_failed before waitLoop emits ended.
func (h *Holder) waitSetupWatch() {
	if h.setup.done == nil {
		return
	}
	select {
	case <-h.setup.done:
	case <-time.After(2 * time.Second):
	}
	h.flushGuestEvents(guestEventCloseTimeout)
}

func (h *Holder) watchSetup(statusR, outR *os.File, hook, kind string, secretRules []redact.Rule, done chan struct{}) {
	defer close(done)
	defer closeFile(statusR)
	defer redact.ClearRules(secretRules)

	var outDone chan struct{}
	var closeOutOnce sync.Once
	closeOut := func() {
		closeOutOnce.Do(func() { closeFile(outR) })
	}
	if outR != nil {
		outDone = make(chan struct{})
		go func() {
			defer close(outDone)
			defer closeOut()
			h.watchSetupOutput(outR, secretRules)
		}()
	}

	code, hasCode := readSetupExitCode(statusR)
	if outDone != nil {
		select {
		case <-outDone:
		case <-time.After(setupOutputDrainGrace):
			closeOut()
			select {
			case <-outDone:
			case <-time.After(setupOutputDrainGrace):
			}
		}
	}
	if !hasCode {
		return
	}
	cleanHook := api.CleanText(hook, 200)
	if code == 0 {
		h.log.Info("setup finished", "kind", kind, "hook", cleanHook)
	} else {
		h.log.Warn("setup failed", "kind", kind, "hook", cleanHook, "exit_code", code)
	}
	h.reportSetupOutcome(code, hook, kind)
}

func readSetupExitCode(r *os.File) (int, bool) {
	if r == nil {
		return 0, false
	}
	line, err := bufio.NewReader(io.LimitReader(r, 64)).ReadString('\n')
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || (err != nil && err != io.EOF) {
		return 0, false
	}
	code, convErr := strconv.Atoi(trimmed)
	if convErr != nil {
		return 0, false
	}
	return code, true
}

func (h *Holder) watchSetupOutput(r *os.File, secretRules []redact.Rule) {
	sink := h.newSetupLogSink(secretRules)
	defer sink.close()

	buf := make([]byte, 4096)
	var prevCR bool
	for {
		n, err := r.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			h.output(appendSetupCRLF(chunk, &prevCR))
			sink.write(chunk)
		}
		if err != nil {
			return
		}
	}
}

// appendSetupCRLF converts lone LF bytes from the setup pipe into CRLF for the
// session's raw-mode terminal stream, matching a PTY's ONLCR translation.
func appendSetupCRLF(in []byte, prevCR *bool) []byte {
	out := make([]byte, 0, len(in)+bytes.Count(in, []byte{'\n'}))
	for _, b := range in {
		if b == '\n' && !*prevCR {
			out = append(out, '\r')
		}
		out = append(out, b)
		*prevCR = b == '\r'
	}
	return out
}

type setupLogSink struct {
	h           *Holder
	guest       bool
	partial     []byte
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
		s.recordLine(string(s.partial))
		s.partial = s.partial[:0]
		chunk = chunk[idx+1:]
	}
}

func (s *setupLogSink) appendPartial(p []byte) {
	if len(s.partial) >= maxSetupPartialBytes {
		return
	}
	rem := maxSetupPartialBytes - len(s.partial)
	if len(p) > rem {
		p = p[:rem]
	}
	s.partial = append(s.partial, p...)
}

func (s *setupLogSink) recordLine(raw string) {
	cleaned := api.CleanText(strings.TrimRight(raw, "\r"), maxSetupLineRunes)
	if strings.TrimSpace(cleaned) == "" {
		return
	}
	redacted, _ := redact.Text([]byte(cleaned), s.secretRules)
	cleaned = string(redacted)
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
	if len(s.partial) > 0 {
		s.recordLine(string(s.partial))
		s.partial = s.partial[:0]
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

func (h *Holder) reportSetupOutcome(code int, hook, kind string) {
	if h.isGuest() {
		h.emitGuestSetup(code, hook, kind)
		return
	}
	evKind := api.EventSetupDone
	alertKind := alerts.SetupDone
	reason := kind
	if code != 0 {
		evKind = api.EventSetupFailed
		alertKind = alerts.SetupFailed
		reason = fmt.Sprintf("%s exited with %d", kind, code)
	}
	cleanHook := api.CleanText(hook, 200)
	c := code
	h.mu.Lock()
	watchEv := api.WatchEvent{
		Event:    evKind,
		Session:  h.id,
		Name:     h.m.Name,
		Agent:    h.m.Agent.Kind,
		Detail:   cleanHook,
		Reason:   reason,
		ExitCode: &c,
	}
	d := h.al.d
	var alertEv alerts.Event
	if d != nil {
		alertEv = h.alertEvent(alertKind)
		alertEv.Detail = cleanHook
		alertEv.Reason = reason
		alertEv.ExitCode = &c
	}
	h.mu.Unlock()
	RecordWatchEvent(watchEv)
	if d != nil {
		d.Notify(alertEv)
	}
}
