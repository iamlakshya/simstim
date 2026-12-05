package supervisor

import (
	"encoding/json"

	"github.com/iamlakshya/simstim/internal/proto"
)

// markAttachedWalled ensures TAttached frames from a walled session always
// carry Walled: true from the trusted supervisor, regardless of guest claims.
func markAttachedWalled(payload []byte) []byte {
	var att proto.Attached
	if json.Unmarshal(payload, &att) != nil {
		return payload
	}
	att.Walled = true
	b, err := json.Marshal(att)
	if err != nil {
		return payload
	}
	return b
}
