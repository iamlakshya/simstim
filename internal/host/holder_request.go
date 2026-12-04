package host

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

func (h *Holder) request(c *hclient, req proto.Request) {
	reply := func(v any, perr *proto.Error) {
		resp := proto.Response{ID: req.ID, OK: perr == nil, Error: perr}
		if perr == nil && v != nil {
			raw, err := json.Marshal(v)
			if err != nil {
				resp.OK = false
				resp.Error = &proto.Error{
					Code:    "error",
					Message: "cannot encode response: " + err.Error(),
					Hint:    "Retry the command, or check the session's holder log.",
				}
			} else {
				resp.Result = raw
			}
		}
		_ = c.w.WriteJSON(proto.TResponse, resp)
	}
	switch req.Op {
	case "info":
		h.mu.Lock()
		m := *h.m
		h.mu.Unlock()
		reply(m, nil)
	case api.OpPeek:
		var args struct {
			Bytes int `json:"bytes"`
		}
		if len(bytes.TrimSpace(req.Args)) > 0 {
			if err := json.Unmarshal(req.Args, &args); err != nil {
				reply(nil, &proto.Error{Code: "bad_request", Message: "the peek request is not valid JSON", Hint: "Update the client and try again."})
				return
			}
		}
		if args.Bytes <= 0 || args.Bytes > 1<<20 {
			args.Bytes = 256 << 10
		}
		h.mu.Lock()
		data, start := h.ring.Tail(args.Bytes)
		cols, rows := h.m.Term.Cols, h.m.Term.Rows
		h.mu.Unlock()
		reply(api.PeekResult{Data: data, Start: start, Cols: cols, Rows: rows}, nil)
	case api.OpRename:
		res, perr := h.handleRenameRequest(req.Args)
		reply(res, perr)
	case api.OpPulled:
		res, perr := h.handlePulledRequest(req.Args)
		reply(res, perr)
	case api.OpPorts:
		h.mu.Lock()
		unit, pid := h.m.Run.Unit != "", h.m.Run.AgentPID
		h.mu.Unlock()
		reply(listeningPorts(sessionPIDs(unit, pid)), nil)
	case "sockets":
		// What the doctor reads (doctor_sockets.go): whether this holder
		// checks its peers. A holder from before the check does not know
		// this op.
		reply(socketsState{PeerCheck: h.peerCheck, Version: version.Version}, nil)
	case "hook":
		// Hooks reach the hook socket only (spec 10.4).
		if c.access != accessHook {
			reply(nil, errNoHooksHere)
			return
		}
		var ev HookEvent
		if err := json.Unmarshal(req.Args, &ev); err != nil {
			reply(nil, &proto.Error{Code: "bad_request", Message: "the hook event is not valid JSON", Hint: "Check the agent's hook configuration."})
			return
		}
		h.mu.Lock()
		h.applyHook(ev)
		h.mu.Unlock()
		reply(api.OKResult{OK: true}, nil)
	case api.OpSend:
		n, perr := h.handleSendRequest(req.Args)
		if perr != nil {
			reply(nil, perr)
			return
		}
		reply(api.SendResult{Bytes: n}, nil)
	case "kill":
		reply(map[string]bool{"killed": true}, nil)
		h.requestStop("killed by request", false)
	default:
		if v, perr, ok := h.debugRequest(req); ok {
			reply(v, perr)
			return
		}
		reply(nil, &proto.Error{Code: "unknown_op", Message: "unknown request " + req.Op, Hint: "Update the host helper or client and try again."})
	}
}

func (h *Holder) handleRenameRequest(raw json.RawMessage) (any, *proto.Error) {
	var args struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(raw, &args) != nil || strings.TrimSpace(args.Name) == "" {
		return nil, &proto.Error{Code: "bad_request", Message: "a name is needed", Hint: "Pass a non-empty name for the session."}
	}
	name := strings.TrimSpace(args.Name)
	if err := checkName(name); err != nil {
		var perr *proto.Error
		if errors.As(err, &perr) {
			return nil, perr
		}
		return nil, &proto.Error{Code: "bad_name", Message: err.Error(), Hint: "Choose a different session name and try again."}
	}
	var perr *proto.Error
	switch err := h.rename(name); {
	case err == nil:
		return api.RenameResult{Name: name}, nil
	case errors.Is(err, errEnding):
		return nil, &proto.Error{Code: "exiting", Message: "the session is ending, so it was not renamed", Hint: "List the sessions to see it."}
	case errors.As(err, &perr):
		return nil, perr
	default:
		return nil, &proto.Error{Code: "save", Message: "cannot save the new name: " + err.Error(), Hint: "Check the host's disk with the host doctor."}
	}
}

func (h *Holder) handleSendRequest(raw json.RawMessage) (int, *proto.Error) {
	var args struct {
		Text  string `json:"text"`
		Enter bool   `json:"enter"`
	}
	if json.Unmarshal(raw, &args) != nil {
		return 0, &proto.Error{Code: "bad_request", Message: "text is needed", Hint: "Pass text to send to the session."}
	}
	data := []byte(args.Text)
	if args.Enter {
		data = append(data, '\r')
	}
	h.mu.Lock()
	exited := h.exited
	h.needInput = false
	h.notifyMsg = ""
	if personTyped(data) {
		h.clearStatusOnInput(data)
	}
	d := h.al.d
	h.mu.Unlock()
	if exited {
		return 0, &proto.Error{Code: "exited", Message: "the session has ended", Hint: "Resume the session or start a new one before sending input."}
	}
	noteTyping(d, data)
	if _, err := h.writePTY(data); err != nil {
		return 0, &proto.Error{Code: "write", Message: err.Error(), Hint: "Check the session's status and try again."}
	}
	return len(data), nil
}

func (h *Holder) handlePulledRequest(raw json.RawMessage) (any, *proto.Error) {
	var args struct {
		Commits []string `json:"commits"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, &proto.Error{Code: "bad_request", Message: "the pulled request is not valid JSON", Hint: "Update the client."}
	}
	valid, err := validatePulledOIDs(args.Commits)
	if err != nil {
		return nil, asProtoError(err)
	}
	if len(valid) == 0 {
		return map[string]bool{"ok": true}, nil
	}
	var perr *proto.Error
	switch err := h.recordPulled(valid); {
	case err == nil:
		return map[string]bool{"ok": true}, nil
	case errors.Is(err, errEnding):
		return nil, &proto.Error{Code: "exiting", Message: "the session is ending, so pulled commits were not recorded", Hint: "Retry after the session stops."}
	case errors.As(err, &perr):
		return nil, perr
	default:
		return nil, &proto.Error{Code: "save", Message: "cannot save pulled commits: " + err.Error(), Hint: "Check the host's disk with the host doctor."}
	}
}

func (h *Holder) recordPulled(valid []string) error {
	unlock, err := lockSessionWait(h.id, renameWait)
	if err != nil {
		return err
	}
	defer unlock()
	h.saveMu.Lock()
	defer h.saveMu.Unlock()
	if h.closed {
		return errEnding
	}
	h.mu.Lock()
	cp := *h.m
	h.mu.Unlock()
	added, err := appendPulledBounded(&cp, valid)
	if err != nil {
		return err
	}
	if len(added) == 0 {
		return nil
	}
	if err := cp.Save(); err != nil {
		return err
	}
	h.mu.Lock()
	h.m.Pulled = cp.Pulled
	h.mu.Unlock()
	return nil
}
