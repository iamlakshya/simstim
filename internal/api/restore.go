package api

import (
	"fmt"
	"strings"
)

const defaultRestoreFailedHint = "Check host health with doctor, or inspect the session logs."

// RestoreResult is one session that restore looked at.
type RestoreResult struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Action string `json:"action"` // restored, skipped, failed
	Why    string `json:"why,omitempty"`
	// Hint is what to try next, after a failure that has one.
	Hint string   `json:"hint,omitempty"`
	Argv []string `json:"argv,omitempty"`
}

// Text is the result as `host restore` and the boot-time restore print
// it: one line, and the hint on a line of its own. Every interpolated field
// is cleaned so terminal control sequences (including RIS) are never emitted.
func (r RestoreResult) Text() string {
	id := CleanText(r.ID, 64)
	name := CleanText(r.Name, 256)
	action := CleanText(r.Action, 64)
	why := CleanText(r.Why, 512)
	s := fmt.Sprintf("%-10s %-20s %-9s %s\n", id, name, action, why)
	hint := CleanText(r.Hint, 512)
	if hint == "" && strings.EqualFold(strings.TrimSpace(action), "failed") {
		hint = defaultRestoreFailedHint
	}
	if hint != "" {
		s += "    Try: " + hint + "\n"
	}
	return s
}
