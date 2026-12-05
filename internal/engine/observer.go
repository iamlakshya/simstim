package engine

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
)

// StepState describes the lifecycle state of a typed progress step emitted by
// the engine.
type StepState string

// Step lifecycle states reported through Observer.Step.
const (
	StepRunning StepState = "running"
	StepDone    StepState = "done"
	StepSkipped StepState = "skipped"
	StepWarn    StepState = "warn"
	StepFailed  StepState = "failed"
)

// Step is one typed progress update sent to an Observer. The CLI formats it as
// terminal lines, the launcher renders it in a sheet, and the stdio API emits
// it as a notification.
type Step struct {
	// ID is a stable machine-readable key (such as "host.pin" or "seed.stage").
	ID string
	// State is the step's current state (running, done, skipped, warn, failed).
	State StepState
	// Message is a concise, single-line human summary.
	Message string
	// Duration is the elapsed time of a finished step, when known.
	Duration time.Duration
	// Detail carries optional structured data for machine adapters.
	Detail map[string]any
}

// AnswerKind describes the expected shape of an answer to a Question.
type AnswerKind string

// Supported AnswerKind shapes for Question and Prompt rows.
const (
	AnswerBool   AnswerKind = "bool"
	AnswerString AnswerKind = "string"
	AnswerChoice AnswerKind = "choice"
	AnswerList   AnswerKind = "list"
)

// Question is an interactive decision requested by the engine through
// Observer.Ask. It carries its canonical Prompt row (with both CLI flag and
// API field names) plus the specific prompt text and context for this call.
type Question struct {
	// Prompt is the canonical row from Prompts().
	Prompt Prompt
	// Text is the human-readable prompt shown in interactive adapters.
	Text string
	// Need describes what the answer authorises for non-interactive errors
	// (such as "a yes to install the helper on box").
	Need string
	// Target names the subject of confirmation when relevant (such as a host
	// name for --confirm).
	Target string
	// Choices lists the allowed answers when Prompt.AnswerKind is AnswerChoice
	// or AnswerList.
	Choices []string
	// Retry optionally holds the complete runnable Try command for
	// non-interactive NeedsAnswer errors, including positional targets and
	// operation-mode flags.
	Retry Try
	// Detail carries optional structured data for adapters that render rich
	// interactive context (such as setup script or repository grant metadata).
	Detail map[string]any
}

// Answer is the reply returned by Observer.Ask.
type Answer struct {
	Confirmed   bool
	Text        string
	Values      []string
	UsedDefault bool
}

// Observer receives typed progress and interactive questions from engine use
// cases. Adapters implement Observer to connect the core to a terminal, TUI,
// JSON-RPC stream or MCP client.
type Observer interface {
	Step(Step)
	Ask(ctx context.Context, q Question) (Answer, error)
}

// NopObserver drops progress steps and treats every Ask as non-interactive
// (input off): prompts with Prompt.Keep return their default, and all others
// return a *NeedsAnswer error.
type NopObserver struct{}

// Step ignores s.
func (NopObserver) Step(Step) {}

// Ask returns the default answer for keep prompts and *NeedsAnswer otherwise.
func (NopObserver) Ask(_ context.Context, q Question) (Answer, error) {
	return AskNonInteractive(nil, q)
}

// AskNonInteractive applies the canonical non-interactive prompt policy:
// prompts with Prompt.Keep emit a skipped step when obs is non-nil and return
// their safe default; all other prompts return *NeedsAnswer.
func AskNonInteractive(obs Observer, q Question) (Answer, error) {
	if q.Prompt.Keep {
		if obs != nil {
			obs.Step(Step{
				ID:      q.Prompt.ID,
				State:   StepSkipped,
				Message: "Input is off; kept the safe default.",
				Detail:  map[string]any{"field": q.Prompt.Field, "default": q.Prompt.Default},
			})
		}
		return Answer{Confirmed: q.Prompt.Default, UsedDefault: true}, nil
	}
	return Answer{}, NewNeedsAnswer(q)
}

// SafeObserver returns obs if non-nil, or NopObserver{}.
func SafeObserver(obs Observer) Observer {
	if obs != nil {
		return obs
	}
	return NopObserver{}
}

// FuncObserver adapts plain callbacks to Observer for thin adapters and tests.
type FuncObserver struct {
	OnStep func(Step)
	OnAsk  func(context.Context, Question) (Answer, error)
}

// Step calls f.OnStep when non-nil.
func (f FuncObserver) Step(s Step) {
	if f.OnStep != nil {
		f.OnStep(s)
	}
}

// Ask delegates to f.OnAsk when non-nil, or falls back to NopObserver{}.Ask.
func (f FuncObserver) Ask(ctx context.Context, q Question) (Answer, error) {
	if f.OnAsk != nil {
		return f.OnAsk(ctx, q)
	}
	return (NopObserver{}).Ask(ctx, q)
}

func emitNoteStep(obs Observer, id, noteCode, msg string) {
	obs.Step(Step{
		ID:      id,
		State:   StepWarn,
		Message: msg,
		Detail:  map[string]any{"note_code": noteCode},
	})
}

func emitWarningStep(obs Observer, id, warningCode string, warn *client.UserError) {
	if warn == nil {
		return
	}
	obs.Step(Step{
		ID:      id,
		State:   StepWarn,
		Message: warn.Msg,
		Detail:  map[string]any{"warning_code": warningCode, "try": warn.Hint},
	})
}

func emitSayStep(obs Observer, id, msg string) {
	obs.Step(Step{
		ID:      id,
		State:   StepDone,
		Message: msg,
		Detail:  map[string]any{"say": true},
	})
}

const maxStepLineBytes = 16 << 10

// stepLineWriter adapts an io.Writer (for client progress streams such as
// EnsureRuntime and UpgradeRuntimeOnUse) into bounded Observer.Step messages
// so internal/engine never writes directly to stdio or buffers unbounded lines.
type stepLineWriter struct {
	mu      sync.Mutex
	obs     Observer
	id      string
	rawLine bool
	rawSay  bool
	buf     bytes.Buffer
}

func newStepLineWriter(obs Observer, id string, rawSay bool) *stepLineWriter {
	return &stepLineWriter{obs: SafeObserver(obs), id: id, rawLine: true, rawSay: rawSay}
}

func newProgressStepWriter(obs Observer, id string) *stepLineWriter {
	return &stepLineWriter{obs: SafeObserver(obs), id: id}
}

func (w *stepLineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	rem := p
	for len(rem) > 0 {
		space := maxStepLineBytes - w.buf.Len()
		if idx := bytes.IndexByte(rem, '\n'); idx >= 0 && idx <= space {
			_, _ = w.buf.Write(rem[:idx])
			w.emitLocked()
			rem = rem[idx+1:]
			continue
		}
		if len(rem) < space {
			_, _ = w.buf.Write(rem)
			break
		}
		_, _ = w.buf.Write(rem[:space])
		w.emitLocked()
		rem = rem[space:]
	}
	return len(p), nil
}

func (w *stepLineWriter) emitLocked() {
	line := strings.TrimRight(w.buf.String(), "\r")
	w.buf.Reset()
	var detail map[string]any
	if w.rawLine {
		detail = map[string]any{"raw_line": true}
		if w.rawSay {
			detail["say"] = true
		}
	} else {
		line = strings.TrimSpace(line)
		if line == "" {
			return
		}
	}
	w.obs.Step(Step{
		ID:      w.id,
		State:   StepRunning,
		Message: line,
		Detail:  detail,
	})
}

// Flush emits any remaining buffered partial line.
func (w *stepLineWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.buf.Len() == 0 {
		return
	}
	w.emitLocked()
}
