package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

// HasStartFailedSession reports whether err carries a persisted session ID
// left on the host after a failed start.
func HasStartFailedSession(err error) bool {
	_, ok := startFailedSessionData(err)
	return ok
}

func startFailedSessionData(err error) (api.StartFailedData, bool) {
	if err == nil {
		return api.StartFailedData{}, false
	}
	var ee *Error
	if errors.As(err, &ee) && ee != nil && len(ee.Data) > 0 {
		var d api.StartFailedData
		if json.Unmarshal(ee.Data, &d) == nil && api.ValidSessionID(d.ID) {
			return d, true
		}
	}
	return client.StartFailedSessionData(err)
}

// EnrichStartFailedError ensures any failed-start error that left a persisted
// errored session record carries both id and address in error.data, names the
// left session and how to remove it in the error message, and sets one Try:
// line (`<brand> rm <host>/<id>`). Safe to call when no record was left or
// more than once.
func EnrichStartFailedError(hostName string, err error) error {
	d, ok := startFailedSessionData(err)
	if !ok {
		return err
	}
	ee := FromError(err)
	if ee == nil {
		return err
	}
	cleanHost := strings.TrimSpace(hostName)
	address := d.ID
	if cleanHost != "" {
		address = cleanHost + "/" + d.ID
	} else if a := strings.TrimSpace(d.Address); a != "" {
		address = a
		if h, _, hasSlash := strings.Cut(address, "/"); hasSlash {
			cleanHost = strings.TrimSpace(h)
		}
	}
	data, _ := json.Marshal(api.StartFailedData{
		ID:      d.ID,
		Address: address,
	})
	leftNote := formatLeftErroredSessionNote(cleanHost, address)
	msg := strings.TrimSpace(ee.Message)
	if !strings.Contains(msg, leftNote) {
		msg = strings.TrimRight(msg, ".")
		if msg == "" {
			msg = leftNote
		} else {
			msg = msg + ". " + leftNote
		}
	}
	return &Error{
		Code:        ee.Code,
		Kind:        ee.Kind,
		Message:     msg,
		Try:         Try{Action: "rm", Args: []string{client.ShellQuote(address)}},
		Suggestions: ee.Suggestions,
		Data:        data,
	}
}

func formatLeftErroredSessionNote(hostName, address string) string {
	quoted := client.ShellQuote(address)
	if hostName != "" {
		return fmt.Sprintf("Errored session %s was left on %s; inspect it with `%s show %s` or remove it with `%s rm %s`",
			address, hostName, brand.Name, quoted, brand.Name, quoted)
	}
	return fmt.Sprintf("Errored session %s was left on the host; inspect it with `%s show %s` or remove it with `%s rm %s`",
		address, brand.Name, quoted, brand.Name, quoted)
}
