package client

import (
	"encoding/json"
	"errors"

	"github.com/iamlakshya/simstim/internal/api"
)

// StartFailedSessionData extracts the persisted session ID (and optional
// address) from err when a host start failed after creating a session record.
func StartFailedSessionData(err error) (api.StartFailedData, bool) {
	if err == nil {
		return api.StartFailedData{}, false
	}
	var ue *UserError
	if !errors.As(err, &ue) || ue == nil || len(ue.Data) == 0 {
		return api.StartFailedData{}, false
	}
	var d api.StartFailedData
	if json.Unmarshal(ue.Data, &d) != nil || !api.ValidSessionID(d.ID) {
		return api.StartFailedData{}, false
	}
	return d, true
}
