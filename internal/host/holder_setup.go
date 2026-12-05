package host

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/redact"
)

const (
	setupOutputDrainGrace = time.Second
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
		return startArgv(m.Agent.EffectiveLaunchArgv(), "", nil, h.notes), nil, nil
	}
	kind, vars := holderHookVars(m, h.guest)
	sr, sw, err := os.Pipe()
	if err != nil {
		h.log.Warn("setup status pipe failed", "err", err)
		return startArgv(m.Agent.EffectiveLaunchArgv(), hook, vars, h.notes), nil, nil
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
	return startArgvWithPipes(m.Agent.EffectiveLaunchArgv(), hook, vars, h.notes, true, ow != nil), sw, ow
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
