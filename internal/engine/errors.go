package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

// Try describes a suggested next action as data so each adapter can format it
// in its own surface (a CLI command with brand.Name, a launcher hint, or an
// API method).
type Try struct {
	// Action is the canonical command or action path (such as "host add" or
	// "config check") when structured.
	Action string
	// Args holds arguments or flags for Action (such as "--yes").
	Args []string
	// Text is a complete rendered hint; when non-empty it takes precedence over
	// Action and Args in FormatCLI.
	Text string
}

// FormatCLI renders t as the single-line "Try:" text used by the CLI.
func (t Try) FormatCLI() string {
	if s := strings.TrimSpace(t.Text); s != "" {
		return s
	}
	if a := strings.TrimSpace(t.Action); a != "" {
		parts := []string{brand.Name, a}
		for _, arg := range t.Args {
			if arg != "" {
				parts = append(parts, arg)
			}
		}
		return strings.Join(parts, " ")
	}
	return ""
}

// Error is the engine's canonical typed error shared across the CLI, launcher,
// stdio JSON-RPC API and MCP adapters (decision 0066, api-architecture 4.3).
type Error struct {
	Code        string
	Kind        client.Kind
	Message     string
	Try         Try
	Suggestions []string
	Data        json.RawMessage
	Err         error
}

// Error implements the error interface.
func (e *Error) Error() string { return e.Message }

// ErrorCode returns e.Code for interface checks across packages.
func (e *Error) ErrorCode() string { return e.Code }

// Unwrap returns the underlying error, if any.
func (e *Error) Unwrap() error { return e.Err }

// As lets callers inspecting *client.UserError match an *Error using its own
// Code, Kind, Message, Try and Data without losing *Error overrides.
func (e *Error) As(target any) bool {
	if e == nil {
		return false
	}
	t, ok := target.(**client.UserError)
	if !ok {
		return false
	}
	*t = e.ToUserError()
	return true
}

// IsCancelled reports whether err represents a user or signal cancellation.
func IsCancelled(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return true
	}
	var ee *Error
	return errors.As(err, &ee) && ee.Kind == client.KindCancelled
}

// ExitCode maps Kind to the CLI exit code of docs/contributing/cli-spec.md 5.1.
func ExitCode(k client.Kind) int {
	return k.ExitCode()
}

// ExitCode returns the CLI exit code for e.Kind.
func (e *Error) ExitCode() int { return ExitCode(e.Kind) }

// SchemaError converts e into the stable wire schema.Error envelope payload.
func (e *Error) SchemaError() schema.Error {
	code := e.Code
	if code == "" {
		code = "error"
	}
	return schema.Error{
		Code:        code,
		Kind:        e.Kind.String(),
		Message:     e.Message,
		Try:         e.Try.FormatCLI(),
		Exit:        e.ExitCode(),
		Suggestions: e.Suggestions,
		Data:        e.Data,
	}
}

// ToUserError converts e into a *client.UserError for legacy CLI rendering.
func (e *Error) ToUserError() *client.UserError {
	code := e.Code
	if code == "" {
		code = "error"
	}
	hint := e.Try.FormatCLI()
	if hint == "" {
		hint = brand.Name + " --help"
	}
	return &client.UserError{
		Msg:  e.Message,
		Hint: hint,
		Code: code,
		Data: e.Data,
		Kind: e.Kind,
	}
}

// NeedsAnswerData is the structured JSON payload carried in NeedsAnswer errors
// for machine adapters (stdio API error data and MCP InputRequiredResult).
type NeedsAnswerData struct {
	QuestionID string     `json:"question_id,omitempty"`
	Command    string     `json:"command,omitempty"`
	Field      string     `json:"field,omitempty"`
	Flag       string     `json:"flag,omitempty"`
	AnswerKind AnswerKind `json:"answer_kind,omitempty"`
	Need       string     `json:"need,omitempty"`
	Target     string     `json:"target,omitempty"`
	Choices    []string   `json:"choices,omitempty"`
}

// NeedsAnswer reports that an operation needs a user answer while input is off.
// The CLI maps it to exit code 4 naming Flag; the stdio API returns it as
// structured error data naming Field; MCP maps it to an InputRequiredResult.
//
//nolint:errname // NeedsAnswer is the error type name specified by decision 0066
type NeedsAnswer struct {
	Question Question
	Code     string
	Message  string
	Flag     string
	Field    string
	Try      Try
}

// NewNeedsAnswer constructs a NeedsAnswer error from q with consistent CLI flag
// and API field metadata.
func NewNeedsAnswer(q Question) *NeedsAnswer {
	need := strings.TrimSpace(q.Need)
	if need == "" {
		need = "an answer"
	}
	cmd := strings.TrimSpace(q.Prompt.Command)
	msg := fmt.Sprintf("needs %s, and input is off", need)
	if cmd != "" {
		msg = fmt.Sprintf("%s needs %s, and input is off", cmd, need)
	}
	try := q.Retry
	if try.FormatCLI() == "" {
		var args []string
		if q.Prompt.Flag != "" {
			args = append(args, q.Prompt.Flag)
			switch {
			case q.Prompt.AnswerKind == AnswerString && q.Target != "":
				args = append(args, client.ShellQuote(q.Target))
			case q.Prompt.AnswerKind == AnswerChoice && len(q.Choices) > 0:
				args = append(args, client.ShellQuote(q.Choices[0]))
			}
		}
		try = Try{Action: cmd, Args: args}
	}
	return &NeedsAnswer{
		Question: q,
		Code:     "needs_answer",
		Message:  msg,
		Flag:     q.Prompt.Flag,
		Field:    q.Prompt.Field,
		Try:      try,
	}
}

// Error implements the error interface.
func (e *NeedsAnswer) Error() string { return e.Message }

// ErrorCode returns e's error code, defaulting to "needs_answer".
func (e *NeedsAnswer) ErrorCode() string {
	if e.Code != "" {
		return e.Code
	}
	return "needs_answer"
}

// EngineError projects e into an *Error with KindNeedsAnswer and structured
// NeedsAnswerData in Data.
func (e *NeedsAnswer) EngineError() *Error {
	flag := e.Flag
	if flag == "" {
		flag = e.Question.Prompt.Flag
	}
	field := e.Field
	if field == "" {
		field = e.Question.Prompt.Field
	}
	data, _ := json.Marshal(NeedsAnswerData{
		QuestionID: e.Question.Prompt.ID,
		Command:    e.Question.Prompt.Command,
		Field:      field,
		Flag:       flag,
		AnswerKind: e.Question.Prompt.AnswerKind,
		Need:       e.Question.Need,
		Target:     e.Question.Target,
		Choices:    e.Question.Choices,
	})
	return &Error{
		Code:    e.ErrorCode(),
		Kind:    client.KindNeedsAnswer,
		Message: e.Message,
		Try:     e.Try,
		Data:    data,
	}
}

// Unwrap allows errors.As(err, &engineErr) to match a *NeedsAnswer directly.
func (e *NeedsAnswer) Unwrap() error { return e.EngineError() }

// FromError normalises any error into an *Error so adapters share one error
// model across engine, client and context errors.
func FromError(err error) *Error {
	if err == nil {
		return nil
	}
	var na *NeedsAnswer
	if errors.As(err, &na) {
		return na.EngineError()
	}
	var ee *Error
	if errors.As(err, &ee) {
		return ee
	}
	var ue *client.UserError
	if errors.As(err, &ue) {
		code := ue.Code
		if code == "" {
			code = "error"
		}
		return &Error{
			Code:    code,
			Kind:    ue.Kind,
			Message: ue.Msg,
			Try:     Try{Text: ue.Hint},
			Data:    ue.Data,
			Err:     err,
		}
	}
	if errors.Is(err, context.Canceled) {
		return &Error{
			Code:    "cancelled",
			Kind:    client.KindCancelled,
			Message: "cancelled",
			Try:     Try{Text: "Run the command again when ready."},
			Err:     err,
		}
	}
	if errors.Is(err, client.ErrClosed) {
		return &Error{
			Code:    "closed",
			Kind:    client.KindFailed,
			Message: "the connection to the host closed",
			Try:     Try{Text: "Run the command again."},
			Err:     err,
		}
	}
	return &Error{
		Code:    "internal",
		Kind:    client.KindFailed,
		Message: err.Error(),
		Try:     Try{Action: "--debug", Text: "Run again with --debug for a trace."},
		Err:     err,
	}
}

// safeHostHintArg returns name shell-quoted when it is a valid host name, or
// "<host>" when it is empty or contains characters no valid host name may have
// (docs/contributing/style.md hint rule 6).
func safeHostHintArg(name string) string {
	if client.ValidHostName(name) {
		return client.ShellQuote(name)
	}
	return "<host>"
}

// safeSessionAddrHint formats host/sessionID for a shell hint, suppressing
// invalid host names or malformed session IDs.
func safeSessionAddrHint(host, sessionID string) string {
	if client.ValidHostName(host) && api.ValidSessionID(sessionID) {
		return client.ShellQuote(host + "/" + sessionID)
	}
	return "<host>/<session>"
}
