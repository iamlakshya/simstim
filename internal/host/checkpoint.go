package host

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supply/launch"
)

// DefaultMicroVMDiskMax is the fallback disk_max threshold (20 GiB) used for
// checkpoint low-disk checks when a manifest does not record Limits.DiskMax
// (isolation spec 21.2).
const DefaultMicroVMDiskMax = 20 << 30

// CheckpointAgentState stores one session's trusted agent conversation ID
// inside a checkpoint JSON sidecar so rewind restores the conversation ID
// from that checkpoint without trusting guest state (isolation spec 21.2).
type CheckpointAgentState struct {
	AgentSessionID string `json:"agent_session_id,omitempty"`
	IDSource       string `json:"id_source,omitempty"`
}

// CheckpointRecord is the JSON sidecar written beside each reflinked
// checkpoints/<UTC>.disk image (isolation spec 21.2).
type CheckpointRecord struct {
	Name          string                          `json:"name"`
	CreatedAt     time.Time                       `json:"created_at"`
	TurnNS        int64                           `json:"turn_ns,omitempty"`
	Refs          map[string]string               `json:"refs,omitempty"`
	AgentSessions map[string]CheckpointAgentState `json:"agent_sessions,omitempty"`
}

// Package-level seams replaced by unit tests.
var (
	checkpointProbeReflink  = ProbeDirReflink
	checkpointCloneFile     = CloneFileStrict
	checkpointStopHolder    = stopWalledHolderChecked
	checkpointStartAgain    = startAgain
	checkpointFetchLiveRefs = fetchSupervisorRefs
	checkpointClock         = time.Now
	slotVMsDirFunc          = launch.SlotVMsDir
)

// SetSlotVMsDirForTest overrides the separate-account vms directory path used
// by SlotSessionDiskPath, SlotCheckpointDiskPath and PruneSessionCheckpoints.
func SetSlotVMsDirForTest(dir string) func() {
	old := slotVMsDirFunc
	slotVMsDirFunc = func() string { return dir }
	return func() { slotVMsDirFunc = old }
}

// CheckpointsOffReason formats the short reason checkpoints cannot run on a
// filesystem that refused FICLONE.
func CheckpointsOffReason(fsName string) string {
	fsName = strings.TrimSpace(fsName)
	if fsName != "" {
		return fsName + " cannot clone files"
	}
	return "this filesystem cannot clone files"
}

// CheckpointDiskPath returns the path of checkpoint name's reflinked disk image.
func CheckpointDiskPath(sessionID, name string) string {
	return filepath.Join(paths.CheckpointsDir(sessionID), name+".disk")
}

// SlotSessionDiskPath returns the path of sessionID's microvm session disk
// inside the root-owned /var/lib/<brand>/vms/<id>/ directory.
func SlotSessionDiskPath(sessionID string) string {
	return filepath.Join(slotVMsDirFunc(), sessionID, "session.disk")
}

// SlotCheckpointDiskPath returns the path of checkpoint name's disk image
// inside the root-owned /var/lib/<brand>/vms/<id>/checkpoints/ directory.
func SlotCheckpointDiskPath(sessionID, name string) string {
	return filepath.Join(slotVMsDirFunc(), sessionID, "checkpoints", name+".disk")
}

func checkpointDiskExists(sessionID, name string) bool {
	if fi, err := os.Stat(CheckpointDiskPath(sessionID, name)); err == nil && !fi.IsDir() {
		return true
	}
	if fi, err := os.Stat(SlotCheckpointDiskPath(sessionID, name)); err == nil && !fi.IsDir() {
		return true
	}
	return false
}

// CheckpointJSONPath returns the path of checkpoint name's JSON sidecar.
func CheckpointJSONPath(sessionID, name string) string {
	return filepath.Join(paths.CheckpointsDir(sessionID), name+".json")
}

// WriteCheckpointRecord writes rec atomically to path with mode 0600.
func WriteCheckpointRecord(path string, rec CheckpointRecord) error {
	if err := paths.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return err
	}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("encode checkpoint metadata: %w", err)
	}
	if err := writeFileAtomicSync(path, append(b, '\n'), 0o600, true, false); err != nil {
		return fmt.Errorf("write checkpoint metadata: %w", err)
	}
	return nil
}

// LoadCheckpoints reads every complete checkpoint pair (<name>.json + <name>.disk)
// for sessionID and returns them sorted newest first.
func LoadCheckpoints(sessionID string) ([]CheckpointRecord, error) {
	dir := paths.CheckpointsDir(sessionID)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read checkpoints dir: %w", err)
	}
	var out []CheckpointRecord
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		name := strings.TrimSuffix(e.Name(), ".json")
		if !api.ValidCheckpointName(name) {
			continue
		}
		if !checkpointDiskExists(sessionID, name) {
			continue
		}
		raw, rerr := os.ReadFile(filepath.Join(dir, e.Name()))
		if rerr != nil {
			continue
		}
		var rec CheckpointRecord
		if json.Unmarshal(raw, &rec) != nil {
			continue
		}
		rec.Name = name
		if rec.CreatedAt.IsZero() {
			if parsed, perr := time.Parse(api.CheckpointTimeFormat, name); perr == nil {
				rec.CreatedAt = parsed.UTC()
			}
		}
		out = append(out, rec)
	}
	sortCheckpointsNewestFirst(out)
	return out, nil
}

func sortCheckpointsNewestFirst(recs []CheckpointRecord) {
	sort.Slice(recs, func(i, j int) bool {
		if !recs[i].CreatedAt.Equal(recs[j].CreatedAt) {
			return recs[i].CreatedAt.After(recs[j].CreatedAt)
		}
		return recs[i].Name > recs[j].Name
	})
}

// PruneCheckpoints keeps the newest keep checkpoint pairs in dir, always
// preserving protectName when non-empty, and removes older .disk and .json
// files.
func PruneCheckpoints(dir string, keep int, protectName string) error {
	return pruneCheckpointsIn(dir, "", keep, protectName)
}

// PruneSessionCheckpoints keeps the newest keep checkpoint pairs for sessionID
// (always preserving protectName when non-empty) and removes older .json and
// .disk files, including separate-account checkpoint disks inside
// /var/lib/<brand>/vms/<id>/checkpoints/ when ownAccount is true.
func PruneSessionCheckpoints(sessionID string, keep int, protectName string, ownAccount bool) error {
	extraDiskDir := ""
	if ownAccount {
		extraDiskDir = filepath.Join(slotVMsDirFunc(), sessionID, "checkpoints")
	}
	return pruneCheckpointsIn(paths.CheckpointsDir(sessionID), extraDiskDir, keep, protectName)
}

func pruneCheckpointsIn(dir, extraDiskDir string, keep int, protectName string) error {
	if keep < 0 {
		return nil
	}
	names := make(map[string]struct{})
	if err := collectCheckpointStems(dir, names); err != nil {
		return err
	}
	if extraDiskDir != "" {
		if err := collectCheckpointStems(extraDiskDir, names); err != nil {
			return err
		}
	}
	if len(names) == 0 {
		return nil
	}
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] > sorted[j] })

	var extraRoot *os.Root
	if extraDiskDir != "" {
		r, rerr := os.OpenRoot(extraDiskDir)
		if rerr != nil {
			if !errors.Is(rerr, os.ErrNotExist) {
				return fmt.Errorf("open slot checkpoints dir for prune: %w", rerr)
			}
		} else {
			extraRoot = r
			defer extraRoot.Close()
		}
	}

	var pruneErrs []error
	kept := 0
	for _, n := range sorted {
		if n == protectName || kept < keep {
			kept++
			continue
		}
		if err := removePrunedCheckpoint(dir, extraRoot, n); err != nil {
			pruneErrs = append(pruneErrs, err)
		}
	}
	return errors.Join(pruneErrs...)
}

func removePrunedCheckpoint(dir string, extraRoot *os.Root, n string) error {
	var diskErrs []error
	if err := os.Remove(filepath.Join(dir, n+".disk")); err != nil && !errors.Is(err, os.ErrNotExist) {
		diskErrs = append(diskErrs, fmt.Errorf("remove checkpoint disk %s: %w", n, err))
	}
	if extraRoot != nil {
		if err := extraRoot.Remove(n + ".disk"); err != nil && !errors.Is(err, os.ErrNotExist) {
			diskErrs = append(diskErrs, fmt.Errorf("remove slot checkpoint disk %s: %w", n, err))
		}
	}
	if len(diskErrs) > 0 {
		// Keep the JSON sidecar until its disk image is actually removed so
		// the checkpoint remains visible and retryable.
		return errors.Join(diskErrs...)
	}
	if err := os.Remove(filepath.Join(dir, n+".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove checkpoint sidecar %s: %w", n, err)
	}
	return nil
}

func collectCheckpointStems(dir string, names map[string]struct{}) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read checkpoints dir for prune: %w", err)
	}
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		stem := strings.TrimSuffix(strings.TrimSuffix(e.Name(), ".json"), ".disk")
		if api.ValidCheckpointName(stem) {
			names[stem] = struct{}{}
		}
	}
	return nil
}

// NextCheckpointName picks a canonical UTC checkpoint name that does not
// collide with any existing checkpoint in sessionID.
func NextCheckpointName(sessionID string, now time.Time) (string, time.Time) {
	t := now.UTC().Truncate(time.Millisecond)
	dir := paths.CheckpointsDir(sessionID)
	for range 1000 {
		cand := t.Format(api.CheckpointTimeFormat)
		_, jErr := os.Stat(filepath.Join(dir, cand+".json"))
		_, dErr := os.Stat(filepath.Join(dir, cand+".disk"))
		_, sErr := os.Stat(SlotCheckpointDiskPath(sessionID, cand))
		if errors.Is(jErr, os.ErrNotExist) && errors.Is(dErr, os.ErrNotExist) && errors.Is(sErr, os.ErrNotExist) {
			return cand, t
		}
		t = t.Add(time.Millisecond)
	}
	return t.Format(api.CheckpointTimeFormat), t
}

func effectiveCheckpoints(m *Manifest) int {
	if !isMicroVM(m) {
		return 0
	}
	if m.Wall.Checkpoints != nil {
		return *m.Wall.Checkpoints
	}
	return api.DefaultCheckpoints
}

// ProbeCheckpointReflinkDir probes whether the filesystem holding sessionID's
// disk checkpoints supports reflinks, probing the separate-account slot
// directory (with a permission-safe filesystem-type fallback when owned by a
// slot account) whenever ownAccount is true. If probe is nil,
// checkpointProbeReflink is used.
func ProbeCheckpointReflinkDir(sessionID, sessDir string, ownAccount bool, probe func(string) (bool, string)) (bool, string) {
	probeDir := existingAncestor(sessDir)
	usedSlot := false
	if ownAccount {
		slotDir := filepath.Dir(SlotSessionDiskPath(sessionID))
		if _, err := os.Stat(slotDir); err == nil {
			probeDir = slotDir
			usedSlot = true
		} else if vmsDir := slotVMsDirFunc(); vmsDir != "" {
			if _, serr := os.Stat(vmsDir); serr == nil {
				probeDir = vmsDir
				usedSlot = true
			}
		}
	}
	if probe != nil {
		return probe(probeDir)
	}
	if ownAccount && usedSlot {
		// Slot directories under /var/lib/<brand>/vms/<id> are owned by the
		// slot account and may not be writable by the unprivileged caller.
		// Run the write-based FICLONE probe directly when writable; on
		// permission denial, inspect the filesystem type instead of probing
		// the unrelated $HOME session directory.
		f, err := os.CreateTemp(probeDir, ".reflink-access-*")
		if err == nil {
			tmp := f.Name()
			_ = f.Close()
			_ = os.Remove(tmp)
			return checkpointProbeReflink(probeDir)
		}
		if errors.Is(err, os.ErrPermission) {
			_, fsName := checkpointProbeReflink(probeDir)
			switch fsName {
			case "btrfs", "xfs":
				return true, fsName
			default:
				return false, fsName
			}
		}
	}
	return checkpointProbeReflink(probeDir)
}

func checkCheckpointEligible(m *Manifest) (int, error) {
	if m.SandboxOf != "" {
		return 0, UserError("rewind_off",
			fmt.Sprintf("checkpoints belong to primary sandbox %s, not child session %s", m.SandboxOf, m.Name),
			fmt.Sprintf("Run %s rewind on %s instead.", brand.Name, m.SandboxOf))
	}
	if !isMicroVM(m) {
		return 0, UserError("rewind_off",
			fmt.Sprintf("checkpoints are off for %s: only microvm sandboxes support checkpoints", m.Name),
			"Start a microvm sandbox to use checkpoints.")
	}
	keep := effectiveCheckpoints(m)
	if keep <= 0 {
		return 0, UserError("rewind_off",
			fmt.Sprintf("checkpoints are off for %s: sandbox.checkpoints is 0", m.Name),
			"Set sandbox.checkpoints to a positive number in config.toml.")
	}
	ok, fsName := ProbeCheckpointReflinkDir(m.ID, paths.SessionDir(m.ID), m.Wall != nil && m.Wall.OwnAccount, nil)
	if !ok {
		hostLabel := "this host"
		hintHost := "<host>"
		if m.HostName != "" {
			hostLabel = m.HostName
			hintHost = m.HostName
		}
		return 0, UserError("rewind_off",
			fmt.Sprintf("checkpoints are off on %s: %s", hostLabel, CheckpointsOffReason(fsName)),
			fmt.Sprintf("%s host show %s", brand.Name, hintHost))
	}
	return keep, nil
}

// ListCheckpoints returns stored disk checkpoints and current branch heads for
// one microvm session (OpCheckpoints, isolation spec 21.2).
func ListCheckpoints(a api.CheckpointsArgs) (api.CheckpointsResult, error) {
	if !validID(a.ID) {
		return api.CheckpointsResult{}, UserError("not_found", "no session "+a.ID, "List sessions to find its ID.")
	}
	m, err := LoadManifest(a.ID)
	if err != nil {
		return api.CheckpointsResult{}, UserError("not_found", "no session "+a.ID, "List sessions to find its ID.")
	}
	keep, err := checkCheckpointEligible(m)
	if err != nil {
		return api.CheckpointsResult{}, err
	}
	recs, err := LoadCheckpoints(m.ID)
	if err != nil {
		return api.CheckpointsResult{}, UserError("checkpoints_failed", "cannot read checkpoints: "+err.Error(), "Check the session folder permissions.")
	}
	items := make([]api.CheckpointMeta, len(recs))
	for i, r := range recs {
		items[i] = api.CheckpointMeta{
			Index:     i + 1,
			Name:      r.Name,
			CreatedAt: r.CreatedAt,
			TurnNS:    r.TurnNS,
			Refs:      maps.Clone(r.Refs),
		}
	}
	curRefs := currentRefsForSession(m)
	res := api.CheckpointsResult{
		ID:          m.ID,
		Name:        m.Name,
		Checkpoints: items,
		CurrentRefs: curRefs,
		MaxKeep:     keep,
	}
	if m.Wall != nil {
		res.Paused = m.Wall.CheckpointsPaused
		res.OffReason = m.Wall.CheckpointsOff
	}
	return res, nil
}

func currentRefsForSession(m *Manifest) map[string]string {
	if alive(m.ID) {
		if live := checkpointFetchLiveRefs(m.ID); len(live) > 0 {
			return live
		}
	}
	if m.Guest != nil && len(m.Guest.Refs) > 0 {
		return maps.Clone(m.Guest.Refs)
	}
	if len(m.LastRefs) > 0 {
		return maps.Clone(m.LastRefs)
	}
	return nil
}

func fetchSupervisorRefs(id string) map[string]string {
	raw, err := HolderRequest(id, "refs", nil, 2*time.Second)
	if err != nil || len(raw) == 0 {
		return nil
	}
	var resp struct {
		Refs map[string]string `json:"refs"`
	}
	if json.Unmarshal(raw, &resp) != nil || len(resp.Refs) == 0 {
		return nil
	}
	return resp.Refs
}
