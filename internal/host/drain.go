package host

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
)

const maxDrainReasonRunes = 200

// DrainReasonPurge is the drain reason written during host.purge. While set,
// every start on the host (walled or unwalled) fails with "draining".
const DrainReasonPurge = "purge"

// DrainMark is the persisted contents of drain.json on the host.
type DrainMark struct {
	Reason string    `json:"reason"`
	Since  time.Time `json:"since"`
}

// DrainLogEntry is one JSON line appended to paths.DrainLog() whenever
// host.drain turns draining on or off (isolation spec 14.11.3, 14.16).
type DrainLogEntry struct {
	At             time.Time `json:"at"`
	Action         string    `json:"action"` // "drain" or "undrain"
	Reason         string    `json:"reason,omitempty"`
	PreviousReason string    `json:"previous_reason,omitempty"`
}

// readDrainMark loads drain.json if present. Only os.ErrNotExist is treated as
// an absent drain mark; unreadable files, malformed JSON, and empty reasons
// return an error so admission callers fail closed.
func readDrainMark() (DrainMark, bool, error) {
	b, err := os.ReadFile(paths.DrainFile())
	if errors.Is(err, os.ErrNotExist) {
		return DrainMark{}, false, nil
	}
	if err != nil {
		return DrainMark{}, false, fmt.Errorf("read drain mark: %w", err)
	}
	var m DrainMark
	if err := json.Unmarshal(b, &m); err != nil {
		return DrainMark{}, false, fmt.Errorf("parse drain mark: %w", err)
	}
	m.Reason = strings.TrimSpace(m.Reason)
	if m.Reason == "" {
		return DrainMark{}, false, errors.New("drain mark has an empty reason")
	}
	return m, true, nil
}

// writeDrainMark atomically writes drain.json with the given reason at now.
// Callers must hold lockPlace.
func writeDrainMark(reason string) error {
	return writeDrainMarkAt(reason, time.Now().UTC())
}

// clearDrainMark removes drain.json if present. Callers must hold lockPlace.
func clearDrainMark() error {
	err := os.Remove(paths.DrainFile())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove drain mark: %w", err)
	}
	return nil
}

func unreadableDrainError(err error) error {
	return UserError(
		api.CodeDraining,
		"cannot read the host drain mark: "+err.Error(),
		"Inspect or remove "+paths.DrainFile()+" on the host, then try again.",
	)
}

// checkDrain refuses new starts when the host is draining or when its drain
// mark cannot be read. Always acquires place.lock so starts cannot race with a
// concurrent purge or SetDrain. A drain mark with reason "purge" refuses every
// start, walled or not (isolation spec 14.12); other drain reasons refuse
// walled sandboxes (isolation spec 14.11.3).
func checkDrain(walled bool) error {
	unlock, err := lockPlace()
	if err != nil {
		return err
	}
	defer unlock()
	m, ok, err := readDrainMark()
	if err != nil {
		return unreadableDrainError(err)
	}
	if !ok {
		return nil
	}
	if m.Reason == DrainReasonPurge {
		return UserError(api.CodeDraining, "this host is being purged, so it takes no new sessions",
			"Wait for the purge to finish.")
	}
	if walled {
		return UserError(api.CodeDraining, fmt.Sprintf("this host is draining (%s), so it takes no new sandboxes", m.Reason),
			brand.Name+" host set <host> drain=off, or pick another host")
	}
	return nil
}

// CurrentDrain returns the active drain mark on this host, or nil when not
// draining. It reads drain.json without creating state folders.
func CurrentDrain() *api.DrainResult {
	m, ok, err := readDrainMark()
	if err != nil {
		return &api.DrainResult{
			Draining: true,
			Reason:   "unreadable drain mark: " + err.Error(),
		}
	}
	if !ok {
		return nil
	}
	since := m.Since
	return &api.DrainResult{
		Draining: true,
		Reason:   m.Reason,
		Since:    &since,
	}
}

// SetDrain turns the host drain mark on with reason, or removes it when on is
// false, under place.lock (isolation spec 14.11.3). Every change is appended
// to paths.DrainLog().
func SetDrain(on bool, reason string) (api.DrainResult, error) {
	if err := CheckCaller(); err != nil {
		return api.DrainResult{}, err
	}
	cleanReason := ""
	if on {
		var err error
		cleanReason, err = validateDrainReason(reason)
		if err != nil {
			return api.DrainResult{}, err
		}
	}

	unlock, err := lockPlace()
	if err != nil {
		return api.DrainResult{}, err
	}
	defer unlock()

	prev, hadPrev, err := readDrainMark()
	if err != nil {
		return api.DrainResult{}, unreadableDrainError(err)
	}
	if hadPrev && prev.Reason == DrainReasonPurge {
		return api.DrainResult{}, UserError(
			api.CodeDraining,
			"this host is being purged, so its drain mark cannot be changed",
			"Wait for the purge to finish.",
		)
	}

	now := time.Now().UTC()
	if on {
		if err := writeDrainMarkAt(cleanReason, now); err != nil {
			return api.DrainResult{}, err
		}
		entry := DrainLogEntry{
			At:     now,
			Action: "drain",
			Reason: cleanReason,
		}
		if hadPrev && prev.Reason != cleanReason {
			entry.PreviousReason = prev.Reason
		}
		if err := appendDrainLog(entry); err != nil {
			return api.DrainResult{}, err
		}
		return api.DrainResult{Draining: true, Reason: cleanReason, Since: &now}, nil
	}

	if err := clearDrainMark(); err != nil {
		return api.DrainResult{}, err
	}
	entry := DrainLogEntry{
		At:     now,
		Action: "undrain",
	}
	if hadPrev {
		entry.PreviousReason = prev.Reason
	}
	if err := appendDrainLog(entry); err != nil {
		return api.DrainResult{}, err
	}
	return api.DrainResult{Draining: false}, nil
}

func validateDrainReason(reason string) (string, error) {
	trimmed := strings.TrimSpace(reason)
	if trimmed == "" {
		return "", UserError(
			"bad_value",
			"drain needs a reason, or off to clear it",
			brand.Name+" host set <host> drain=reboot",
		)
	}
	if strings.EqualFold(trimmed, DrainReasonPurge) {
		return "", UserError(
			"bad_value",
			fmt.Sprintf("drain reason %q is reserved for host purge", DrainReasonPurge),
			brand.Name+" host set <host> drain=maintenance",
		)
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return "", UserError(
				"bad_value",
				"drain reason cannot hold control characters",
				brand.Name+" host set <host> drain=reboot",
			)
		}
	}
	if utf8.RuneCountInString(trimmed) > maxDrainReasonRunes {
		return "", UserError(
			"bad_value",
			fmt.Sprintf("drain reason is too long (at most %d characters)", maxDrainReasonRunes),
			brand.Name+" host set <host> drain=reboot",
		)
	}
	return trimmed, nil
}

func writeDrainMarkAt(reason string, since time.Time) error {
	if err := paths.EnsurePrivateDir(paths.StateDir()); err != nil {
		return err
	}
	doc := DrainMark{Reason: strings.TrimSpace(reason), Since: since.UTC()}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("encode drain mark: %w", err)
	}
	b = append(b, '\n')
	return writeFileAtomicSynced(paths.DrainFile(), b, 0o600)
}

func appendDrainLog(entry DrainLogEntry) error {
	if err := paths.EnsurePrivateDir(paths.StateDir()); err != nil {
		return err
	}
	b, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("encode drain log entry: %w", err)
	}
	b = append(b, '\n')
	f, err := os.OpenFile(paths.DrainLog(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open drain log: %w", err)
	}
	_, werr := f.Write(b)
	cerr := f.Close()
	if werr != nil {
		return fmt.Errorf("write drain log: %w", werr)
	}
	if cerr != nil {
		return fmt.Errorf("close drain log: %w", cerr)
	}
	return nil
}
