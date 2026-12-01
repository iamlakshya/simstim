package host

import (
	"bytes"
	"encoding/json"

	"github.com/iamlakshya/simstim/internal/proto"
)

// decodeArgs decodes req's arguments into a. When they are not valid JSON it
// answers the request with bad_request and returns false, so a handler only
// returns.
func (b *bridge) decodeArgs(req proto.Request, a any) bool {
	if err := json.Unmarshal(req.Args, a); err != nil {
		b.reply(req.ID, nil, UserError("bad_request", "the "+req.Op+" request is not valid JSON", "Update the client."))
		return false
	}
	return true
}

// decodeOptionalArgs is decodeArgs for a request whose arguments may be
// left out, which keeps a's zero value.
func (b *bridge) decodeOptionalArgs(req proto.Request, a any) bool {
	return len(bytes.TrimSpace(req.Args)) == 0 || b.decodeArgs(req, a)
}
