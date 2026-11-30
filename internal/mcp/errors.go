package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"

	"github.com/google/jsonschema-go/jsonschema"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/schema"
)

func mustOutputSchema(name string) *jsonschema.Schema {
	s, err := schema.Generate(name)
	if err != nil {
		panic(fmt.Sprintf("internal/mcp: generate output schema %q: %v", name, err))
	}
	return s
}

// toolErrorResult converts any error into an MCP tool result with isError: true
// and the canonical schema.Error object in both StructuredContent and JSON-safe
// text Content (api-architecture 4.3).
func toolErrorResult(err error) *sdkmcp.CallToolResult {
	se := engine.FromError(err).SchemaError()
	raw, merr := json.Marshal(se)
	var text string
	if merr != nil {
		text = se.Message
	} else {
		text = string(api.JSONSafe(raw))
	}
	return &sdkmcp.CallToolResult{
		IsError: true,
		Content: []sdkmcp.Content{
			&sdkmcp.TextContent{Text: text},
		},
		StructuredContent: se,
	}
}

func invalidArgError(msg, tryText string) *engine.Error {
	return &engine.Error{
		Code:    "invalid_argument",
		Kind:    client.KindUsage,
		Message: msg,
		Try:     engine.Try{Text: tryText},
	}
}

func refusedError(code, msg, tryText string) *engine.Error {
	return &engine.Error{
		Code:    code,
		Kind:    client.KindRefused,
		Message: msg,
		Try:     engine.Try{Text: tryText},
	}
}

func confirmRequiredError(tool, need, target, tryText string, kind engine.AnswerKind) *engine.Error {
	na := &engine.NeedsAnswer{
		Question: engine.Question{
			Prompt: engine.Prompt{
				ID:         "mcp." + tool + ".confirm",
				Command:    tool,
				Field:      "confirm",
				AnswerKind: kind,
			},
			Need:   need,
			Target: target,
		},
		Code:    "needs_answer",
		Message: fmt.Sprintf("%s needs %s", tool, need),
		Field:   "confirm",
		Try:     engine.Try{Text: tryText},
	}
	return na.EngineError()
}

// mcpObserver forwards engine.Observer steps as MCP notifications/progress when
// the client provides a progressToken, and handles non-interactive prompts
// using the canonical engine prompt rules.
type mcpObserver struct {
	ctx     context.Context
	session *sdkmcp.ServerSession
	token   any
	seq     atomic.Int64
}

func newMCPObserver(ctx context.Context, req *sdkmcp.CallToolRequest) *mcpObserver {
	if req == nil || req.Session == nil {
		return &mcpObserver{ctx: ctx}
	}
	return &mcpObserver{
		ctx:     ctx,
		session: req.Session,
		token:   req.Params.GetProgressToken(),
	}
}

func (o *mcpObserver) Step(st engine.Step) {
	if o == nil || o.session == nil || o.token == nil {
		return
	}
	msg := strings.TrimSpace(st.Message)
	if msg == "" {
		msg = st.ID
	} else if st.ID != "" {
		msg = st.ID + ": " + msg
	}
	n := o.seq.Add(1)
	_ = o.session.NotifyProgress(o.ctx, &sdkmcp.ProgressNotificationParams{
		ProgressToken: o.token,
		Progress:      float64(n),
		Message:       msg,
	})
}

func (o *mcpObserver) Ask(_ context.Context, q engine.Question) (engine.Answer, error) {
	if q.Prompt.Keep {
		o.Step(engine.Step{
			ID:      q.Prompt.ID,
			State:   engine.StepSkipped,
			Message: "Input is off; kept the safe default.",
		})
		return engine.Answer{Confirmed: q.Prompt.Default, UsedDefault: true}, nil
	}
	return engine.Answer{}, engine.NewNeedsAnswer(q)
}
