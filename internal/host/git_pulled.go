package host

import (
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

// MaxPulledCommits caps Manifest.Pulled across supervisors, holders and offline
// manifest updates so pulled history stays well below maxManifestBytes.
const MaxPulledCommits = 4096

// RecordPulled records commit OIDs successfully pulled from session a.ID in
// its manifest (spec 6.10). Whenever a live manifest owner is running (a walled
// supervisor, a none-driver supervisor or a legacy unwalled holder), updates
// route through it so later manifest saves never erase pulled records.
func RecordPulled(a api.PulledArgs) error {
	if err := CheckCaller(); err != nil {
		return err
	}
	if !validID(a.ID) {
		return UserError("not_found", "no session "+a.ID, "List sessions to find its ID.")
	}
	valid, err := validatePulledOIDs(a.Commits)
	if err != nil {
		return err
	}
	if len(valid) == 0 {
		return nil
	}
	for range 2 {
		if alive(a.ID) {
			_, err := HolderRequest(a.ID, api.OpPulled, map[string][]string{"commits": valid}, 5*time.Second)
			if err == nil || !holderWentAway(err) {
				return err
			}
		}
		unlock, err := lockSessionWait(a.ID, renameWait)
		if err != nil {
			return err
		}
		if alive(a.ID) {
			unlock()
			continue
		}
		defer unlock()
		m, err := LoadManifest(a.ID)
		if err != nil {
			return UserError("not_found", "no session "+a.ID, "List sessions to find its ID.")
		}
		added, err := appendPulledBounded(m, valid)
		if err != nil {
			return err
		}
		if len(added) == 0 {
			return nil
		}
		return m.Save()
	}
	return UserError("busy", "session "+a.ID+" stopped or started again while recording pulled commits",
		"Try pulling again.")
}

func validatePulledOIDs(commits []string) ([]string, error) {
	seen := make(map[string]struct{}, len(commits))
	var valid []string
	for _, c := range commits {
		if !api.IsValidGitOID(c) {
			return nil, UserError("bad_request", "invalid commit ID in pulled request", "Update the client.")
		}
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		valid = append(valid, c)
	}
	return valid, nil
}

// PlanPulledAdditions deduplicates valid commit OIDs against m.Pulled and
// validates that adding them stays within MaxPulledCommits and
// MaxManifestBytes without mutating m. Shared by live supervisor pulls and
// offline RecordPulled.
func PlanPulledAdditions(m *Manifest, valid []string) ([]string, error) {
	existing := make(map[string]struct{}, len(m.Pulled)+len(valid))
	for _, oid := range m.Pulled {
		existing[oid] = struct{}{}
	}
	var added []string
	for _, c := range valid {
		if _, ok := existing[c]; ok {
			continue
		}
		existing[c] = struct{}{}
		added = append(added, c)
	}
	if len(added) == 0 {
		return nil, nil
	}
	if len(m.Pulled)+len(added) > MaxPulledCommits {
		return nil, UserError("pulled_limit",
			fmt.Sprintf("pulled commit history exceeds the %d-entry manifest limit", MaxPulledCommits),
			"Start a fresh session after pulling your work.")
	}
	cp := *m
	cp.Pulled = append(slices.Clone(m.Pulled), added...)
	encoded, err := json.MarshalIndent(&cp, "", "  ")
	if err != nil || len(encoded) > MaxManifestBytes {
		return nil, UserError("pulled_limit",
			fmt.Sprintf("recording pulled commits would exceed the %d-byte manifest limit", MaxManifestBytes),
			"Start a fresh session after pulling your work.")
	}
	return added, nil
}

func appendPulledBounded(m *Manifest, valid []string) ([]string, error) {
	added, err := PlanPulledAdditions(m, valid)
	if err != nil || len(added) == 0 {
		return added, err
	}
	m.Pulled = append(slices.Clone(m.Pulled), added...)
	return added, nil
}
