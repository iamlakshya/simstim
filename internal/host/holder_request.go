package host

import (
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
		if v != nil {
			resp.Result, _ = json.Marshal(v)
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
		_ = json.Unmarshal(req.Args, &args)
		if args.Bytes <= 0 || args.Bytes > 1<<20 {
			args.Bytes = 256 << 10
		}
		h.mu.Lock()
		data, start := h.ring.Tail(args.Bytes)
		cols, rows := h.m.Term.Cols, h.m.Term.Rows
		h.mu.Unlock()
		reply(api.PeekResult{Data: data, Start: start, Cols: cols, Rows: rows}, nil)
	case api.OpRename:
		var args struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(req.Args, &args) != nil || strings.TrimSpace(args.Name) == "" {
			reply(nil, &proto.Error{Code: "bad_request", Message: "a name is needed", Hint: "Pass a non-empty name for the session."})
			return
		}
		name := strings.TrimSpace(args.Name)
		if err := checkName(name); err != nil {
			var perr *proto.Error
			if errors.As(err, &perr) {
				reply(nil, perr)
				return
			}
			reply(nil, &proto.Error{Code: "bad_name", Message: err.Error()})
			return
		}
		var perr *proto.Error
		switch err := h.rename(name); {
		case err == nil:
			reply(api.RenameResult{Name: name}, nil)
		case errors.Is(err, errEnding):
			reply(nil, &proto.Error{Code: "exiting", Message: "the session is ending, so it was not renamed", Hint: "List the sessions to see it."})
		case errors.As(err, &perr):
			reply(nil, perr)
		default:
			reply(nil, &proto.Error{Code: "save", Message: "cannot save the new name: " + err.Error(), Hint: "Check the host's disk with the host doctor."})
		}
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
		if json.Unmarshal(req.Args, &ev) == nil {
			h.mu.Lock()
			h.applyHook(ev)
			h.mu.Unlock()
		}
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
		go h.stop("killed by request", false)
	default:
		if v, perr, ok := h.debugRequest(req); ok {
			reply(v, perr)
			return
		}
		reply(nil, &proto.Error{Code: "unknown_op", Message: "unknown request " + req.Op})
	}
}

func (h *Holder) handleSendRequest(raw json.RawMessage) (int, *proto.Error) {
	var args struct {
		Text  string `json:"text"`
		Enter bool   `json:"enter"`
	}
	if json.Unmarshal(raw, &args) != nil {
		return 0, &proto.Error{Code: "bad_request", Message: "text is needed"}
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
		return 0, &proto.Error{Code: "exited", Message: "the session has ended"}
	}
	noteTyping(d, data)
	if _, err := h.ptmx.Write(data); err != nil {
		return 0, &proto.Error{Code: "write", Message: err.Error()}
	}
	return len(data), nil
}
