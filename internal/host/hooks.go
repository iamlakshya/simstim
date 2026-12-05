package host

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

// HookEvent is what an agent's hook reports.
type HookEvent struct {
	Event   string          `json:"event"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// currentHelper is the stable path of the newest installed helper, so hooks in
// long-running sessions keep working after an upgrade.
func currentHelper() string {
	return filepath.Join(paths.BinDir(), "current", brand.HostBinary)
}

// hookArgs fills the {hook} and {hook_bin} placeholders of an agent's hook arguments.
func hookArgs(args []string) []string {
	return hookArgsWithBin(args, currentHelper())
}

// hookArgsWithBin fills {hook} and {hook_bin} using bin as the helper binary path
// (for example /opt/<brand>/bin/<helper> inside a process-wall sandbox).
func hookArgsWithBin(args []string, bin string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		a = strings.ReplaceAll(a, "{hook}", shellQuote(bin)+" hook")
		a = strings.ReplaceAll(a, "{hook_bin}", bin)
		out[i] = a
	}
	return out
}

func shellQuote(s string) string { return api.ShellQuote(s) }

// RunHook is the `hook <event>` command that agents call. It forwards the event
// to the session's holder and always exits quickly and cleanly, so a hook can
// never slow down or break the agent.
func RunHook(event string, args []string) {
	sock := hookSocket()
	if sock == "" {
		return
	}
	var payload []byte
	if len(args) > 0 && strings.HasPrefix(strings.TrimSpace(args[len(args)-1]), "{") {
		payload = []byte(args[len(args)-1]) // some agents pass JSON as the last argument
	} else if st, err := os.Stdin.Stat(); err == nil && st.Mode()&os.ModeCharDevice == 0 {
		done := make(chan []byte, 1)
		go func() {
			b, _ := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
			done <- b
		}()
		select {
		case payload = <-done:
		case <-time.After(500 * time.Millisecond):
		}
	}
	if len(payload) > 0 && !json.Valid(payload) {
		payload = nil
	}
	d := net.Dialer{Timeout: 300 * time.Millisecond}
	conn, err := d.DialContext(context.Background(), "unix", sock)
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	w := proto.NewWriter(conn)
	r := bufio.NewReader(conn)
	if w.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: roleHook}) != nil {
		return
	}
	if f, err := proto.Read(r); err != nil || f.Type != proto.THello {
		return
	}
	ev, _ := json.Marshal(HookEvent{Event: event, Payload: payload})
	_ = w.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: "hook", Args: ev})
	_, _ = proto.Read(r)
}

// hookSocket is the socket that a hook sends its event to: the hook socket
// that the agent's environment names. A session that an older helper
// started names only its session socket. Its holder is that older helper
// too, and takes hook events there. A new holder never does: a resume or a
// restore gives the session the hook socket first (withHookSocket).
func hookSocket() string {
	if sock := os.Getenv(brand.Env("HOOK_SOCK")); sock != "" {
		return sock
	}
	return os.Getenv(brand.Env("SOCK"))
}

// withHookSocket returns env, a session's environment, naming only the hook
// socket of session id. An older helper named the session socket instead.
// A restore or a resume starts a new holder, which serves hooks only on the
// hook socket.
func withHookSocket(env []string, id string) []string {
	return withHookSocketPath(env, paths.HookSocket(id))
}

func withHookSocketPath(env []string, hookSock string) []string {
	sock, hook := brand.Env("SOCK")+"=", brand.Env("HOOK_SOCK")+"="
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if !strings.HasPrefix(kv, sock) && !strings.HasPrefix(kv, hook) {
			out = append(out, kv)
		}
	}
	return append(out, hook+hookSock)
}

// applyHook updates the holder's view of the session from a hook event.
// The caller holds h.mu.
func (h *Holder) applyHook(ev HookEvent) {
	now := time.Now().UTC()
	if rule, ok := agents.FindHookRule(h.m.Agent.Kind, ev.Event); ok {
		h.applyAgentHookRule(rule, ev, now)
		return
	}
	var p struct {
		SessionID string `json:"session_id"`
		Source    string `json:"source"`
		Message   string `json:"message"`
	}
	_ = json.Unmarshal(ev.Payload, &p)
	switch ev.Event {
	case "session-start":
		if !h.keepAgentID(p.SessionID, p.Source, now) {
			return // the event changes nothing
		}
	case "prompt":
		h.hookBusy, h.needInput, h.notifyMsg = true, false, ""
		h.osc7501, h.osc133 = oscStatus{}, oscStatus{}
	case "stop":
		h.markTurnDone(now)
	case "notification":
		h.needInput = true
		h.notifyMsg = p.Message
	}
	h.hookSeen = true
	h.dirty = true
}

func (h *Holder) markTurnDone(now time.Time) {
	h.hookBusy, h.needInput, h.notifyMsg = false, false, ""
	h.osc7501, h.osc133 = oscStatus{}, oscStatus{}
	h.lastTurnEnd = now
}

func (h *Holder) applyAgentHookRule(rule agents.HookEventRule, ev HookEvent, now time.Time) {
	var fields map[string]any
	_ = json.Unmarshal(ev.Payload, &fields)
	strField := func(key string) string {
		if key == "" || fields == nil {
			return ""
		}
		if s, ok := fields[key].(string); ok {
			return s
		}
		return ""
	}
	if rule.IDField != "" {
		if id := strField(rule.IDField); id != "" {
			if agent, ok := agents.Find(h.m.Agent.Kind); ok && agent.IDPattern != "" {
				_ = h.keepAgentID(id, ev.Event, now)
			}
		}
	}
	typeField := rule.TypeField
	if typeField == "" {
		typeField = "type"
	}
	evType := strField(typeField)
	switch {
	case slices.Contains(rule.TurnDoneTypes, evType):
		h.markTurnDone(now)
	case slices.Contains(rule.PromptTypes, evType):
		h.hookBusy, h.needInput, h.notifyMsg = true, false, ""
		h.osc7501, h.osc133 = oscStatus{}, oscStatus{}
	case slices.Contains(rule.NotifyTypes, evType):
		h.needInput = true
		h.notifyMsg = strField(rule.MessageField)
	}
	h.hookSeen = true
	h.dirty = true
}

// MaxAgentIDHistory caps how many agent session ID transitions a manifest keeps.
const (
	MaxAgentIDHistory     = 64
	maxAgentIDSourceRunes = 64
)

// AppendAgentIDHistory records a verified hook-reported agent session ID on a,
// bounding both the recorded source metadata and the total history length.
func AppendAgentIDHistory(a *AgentInfo, id, source string, now time.Time) string {
	cleanSource := api.CleanText(source, maxAgentIDSourceRunes)
	a.AgentSessionID = id
	a.IDSource = "hook"
	a.IDHistory = append(a.IDHistory, IDEvent{ID: id, Source: cleanSource, At: now})
	if len(a.IDHistory) > MaxAgentIDHistory {
		trimmed := make([]IDEvent, MaxAgentIDHistory)
		copy(trimmed, a.IDHistory[len(a.IDHistory)-MaxAgentIDHistory:])
		a.IDHistory = trimmed
	}
	return cleanSource
}

// keepAgentID records id, the agent's own session ID from a session-start
// hook, for the agent's resume command (resumeArgv). A hook runs what the
// agent tells it to, so the ID can be any text, such as a flag that turns
// the agent's approvals off at its next start. The holder keeps the ID only
// when it has the form of the agent's IDs (agents.Agent.CheckID), even when
// it is the ID that the session already has: an older helper kept any ID.
// If it does not, the holder logs why and reports false. The caller holds
// h.mu.
func (h *Holder) keepAgentID(id, source string, now time.Time) bool {
	if id == "" {
		return true
	}
	agent, _ := agents.Find(h.m.Agent.Kind)
	if err := agent.CheckID(id); err != nil {
		h.log.Warn("session ID from a hook not kept", "reason", err.Error(), "kind", h.m.Agent.Kind, "id", clip(id, 80))
		return false
	}
	if id == h.m.Agent.AgentSessionID {
		// The startup hook repeats the ID that the host chose. The hook
		// counts as seen, and the history gets no second entry.
		return true
	}
	cleanSource := AppendAgentIDHistory(&h.m.Agent, id, source, now)
	h.emitGuestAgentID(id, cleanSource)
	return true
}
