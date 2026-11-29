package host

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/api"
)

// holderSetup holds the status pipe state for a setup or resume hook running
// before the agent in startArgvWithStatus.
type holderSetup struct {
	statusR *os.File
	hook    string
	kind    string
	done    chan struct{}
}

// prepareStartCommand builds the command argv and optional fd-3 status pipe
// when a setup or resume hook runs before the agent. The caller must close the
// returned write pipe after cmd.Start (and close h.setup.statusR on error).
func (h *Holder) prepareStartCommand(m *Manifest) (argv []string, statusW *os.File) {
	hook := m.RunHook
	m.RunHook = ""
	if hook == "" {
		return startArgv(m.Agent.Argv, "", nil, h.notes), nil
	}
	kind, vars := holderHookVars(m, h.guest)
	r, w, err := os.Pipe()
	if err != nil {
		h.log.Warn("setup status pipe failed", "err", err)
		return startArgv(m.Agent.Argv, hook, vars, h.notes), nil
	}
	h.setup.statusR = r
	h.setup.hook = hook
	h.setup.kind = kind
	return startArgvWithStatus(m.Agent.Argv, hook, vars, h.notes, true), w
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

func (h *Holder) closeSetupStatusReader() {
	if h.setup.statusR != nil {
		_ = h.setup.statusR.Close()
		h.setup.statusR = nil
	}
}

func (h *Holder) abortSetupStatusPipe(w *os.File) {
	closeFile(w)
	h.closeSetupStatusReader()
}

func attachSetupStatusPipe(cmd *exec.Cmd, w *os.File) {
	if w != nil {
		cmd.ExtraFiles = []*os.File{w}
	}
}

func closeFile(f *os.File) {
	if f != nil {
		_ = f.Close()
	}
}

// startSetupWatch begins reading the setup/resume hook's exit code from the
// status pipe created in prepareStartCommand. Must be called after startAlerts
// and emitGuestStart so events are never dropped or delivered before startup.
func (h *Holder) startSetupWatch() {
	r := h.setup.statusR
	if r == nil {
		return
	}
	hook, kind := h.setup.hook, h.setup.kind
	h.setup.statusR = nil
	done := make(chan struct{})
	h.setup.done = done
	go h.watchSetupStatus(r, hook, kind, done)
}

// waitSetupWatch waits for the setup status goroutine to finish emitting its
// setup_done / setup_failed event before waitLoop emits the session's ended
// event, so fast-exiting agents never race ended ahead of the setup event.
func (h *Holder) waitSetupWatch() {
	if h.setup.done == nil {
		return
	}
	select {
	case <-h.setup.done:
	case <-time.After(time.Second):
	}
}

func (h *Holder) watchSetupStatus(r *os.File, hook, kind string, done chan struct{}) {
	defer close(done)
	defer r.Close()
	line, err := bufio.NewReader(io.LimitReader(r, 64)).ReadString('\n')
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || (err != nil && err != io.EOF) {
		return
	}
	code, convErr := strconv.Atoi(trimmed)
	if convErr != nil {
		return
	}
	h.reportSetupOutcome(code, hook, kind)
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
	RecordWatchEvent(api.WatchEvent{
		Event:    evKind,
		Session:  h.id,
		Name:     h.m.Name,
		Agent:    h.m.Agent.Kind,
		Detail:   cleanHook,
		Reason:   reason,
		ExitCode: &c,
	})
	if h.al.d != nil {
		ev := h.alertEvent(alertKind)
		ev.Detail = cleanHook
		ev.Reason = reason
		ev.ExitCode = &c
		h.al.d.Notify(ev)
	}
	h.mu.Unlock()
}
