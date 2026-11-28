package host

import (
	"encoding/json"
	"time"

	"github.com/iamlakshya/simstim/internal/proto"
)

// handlePolicy forwards policy and held-request operations from the bridge to
// a walled session's supervisor (isolation spec 7.2, 10.4 and 10.5).
func (b *bridge) handlePolicy(req proto.Request) {
	var idObj struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(req.Args, &idObj); err != nil {
		b.reply(req.ID, nil, UserError("bad_request", "the "+req.Op+" request is not valid JSON", "Update the client."))
		return
	}
	if !validID(idObj.ID) {
		b.reply(req.ID, nil, UserError("not_found", "no session "+idObj.ID, "List sessions with ls."))
		return
	}
	m, err := LoadManifest(idObj.ID)
	if err != nil {
		b.reply(req.ID, nil, UserError("not_found", "no session "+idObj.ID, "List sessions with ls."))
		return
	}
	targetID := m.ID
	if m.SandboxOf != "" {
		primary, perr := LoadManifest(m.SandboxOf)
		if perr != nil {
			b.reply(req.ID, nil, UserError("not_found", "no sandbox session "+m.SandboxOf, "List sessions with ls."))
			return
		}
		m = primary
		targetID = primary.ID
	}
	if !isWalled(m) {
		b.reply(req.ID, nil, UserError("bad_request", "network policy applies only to walled sessions", "Start a walled session with --wall process or --wall gvisor."))
		return
	}
	payload := req.Args
	res, err := HolderRequest(targetID, req.Op, payload, 5*time.Second)
	if err != nil {
		b.reply(req.ID, nil, err)
		return
	}
	b.reply(req.ID, res, nil)
}
