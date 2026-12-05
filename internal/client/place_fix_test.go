package client

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestFilterRejectsInvalidHostSandboxSizesAndCorruptImagesLock(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	need := api.Need{Memory: 4 * gib, MinLevel: api.LevelMicroVM}
	req := PlaceRequest{Settings: DefaultSettings(), Need: need, Now: now}

	// Invalid [host.sandbox] memory must reject the candidate with its error
	// instead of silently falling back to the base need.
	badCand := Candidate{
		Host:  Host{Name: "bad-sizes", Sandbox: &HostSandbox{Memory: "not-a-size"}},
		Wake:  WakeClassAwake,
		Facts: &api.HostFacts{Arch: "amd64", Level: api.LevelMicroVM, Room: 16 * gib, DiskFree: 20 * gib},
	}
	ok, rej := Filter([]Candidate{badCand}, need, req, nil)
	if len(ok) != 0 || len(rej) != 1 {
		t.Fatalf("Filter(bad sizes) = (%d ok, %d rej), want (0, 1)", len(ok), len(rej))
	}
	if rej[0].RejectCode != rejectBadConfig || rej[0].Reason == "" {
		t.Fatalf("bad sizes rejection = %+v, want rejectBadConfig with reason", rej[0])
	}

	// Non-image_elsewhere errors from ResolvePinnedImageForHost (e.g. corrupt
	// images.lock) must fail closed by rejecting the candidate.
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	lockPath := ImagesLockPath()
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockPath, []byte("[[broken toml"), 0o600); err != nil {
		t.Fatal(err)
	}
	imgNeed := api.Need{Memory: 4 * gib, MinLevel: api.LevelMicroVM, Image: "devtools"}
	imgCand := Candidate{
		Host:  Host{Name: "box"},
		Wake:  WakeClassAwake,
		Facts: &api.HostFacts{Arch: "amd64", Level: api.LevelMicroVM, Room: 16 * gib, DiskFree: 20 * gib},
	}
	ok, rej = Filter([]Candidate{imgCand}, imgNeed, PlaceRequest{Settings: DefaultSettings(), Need: imgNeed, Now: now}, nil)
	if len(ok) != 0 || len(rej) != 1 {
		t.Fatalf("Filter(corrupt images.lock) = (%d ok, %d rej), want (0, 1)", len(ok), len(rej))
	}
	if rej[0].RejectCode != rejectImage || rej[0].Reason == "" {
		t.Fatalf("corrupt images.lock rejection = %+v, want rejectImage with reason", rej[0])
	}
}

func TestExplainDisplaysComputedZeroEffectiveRoomNotRawFactsRoom(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	need := api.Need{Memory: 4 * gib, MinLevel: api.LevelMicroVM}
	cands := []Candidate{
		{
			Host:  Host{Name: "reserved-out"},
			Wake:  WakeClassAwake,
			Facts: &api.HostFacts{Arch: "amd64", Level: api.LevelMicroVM, MemTotal: 16 * gib, Room: 4 * gib, DiskFree: 20 * gib},
		},
		{
			Host:  Host{Name: "draining-box"},
			Wake:  WakeClassAwake,
			Facts: &api.HostFacts{Arch: "amd64", Level: api.LevelMicroVM, MemTotal: 16 * gib, Room: 8 * gib, DiskFree: 20 * gib, Draining: "maintenance"},
		},
	}
	recent := []Placement{{ID: "p1", Host: "reserved-out", Memory: 4 * gib, At: now.Add(-10 * time.Second)}}
	ok, rej := Filter(cands, need, PlaceRequest{Settings: DefaultSettings(), Need: need, Now: now}, recent)
	if len(ok) != 0 || len(rej) != 2 {
		t.Fatalf("Filter = (%d ok, %d rej), want (0, 2)", len(ok), len(rej))
	}
	if !rej[0].EffectiveRoomKnown || rej[0].EffectiveRoom != 0 {
		t.Fatalf("reserved-out EffectiveRoom=%d Known=%v, want 0/true", rej[0].EffectiveRoom, rej[0].EffectiveRoomKnown)
	}

	table := Explain(ok, rej, need)
	for _, line := range strings.Split(table, "\n") {
		if strings.Contains(line, "reserved-out") {
			if !strings.Contains(line, "0 GiB") || strings.Contains(line, "  4 GiB  ") {
				t.Errorf("Explain showed raw room instead of 0 GiB for reserved-out:\n%s", line)
			}
		}
		if strings.Contains(line, "draining-box") {
			if !strings.Contains(line, "8 GiB") {
				t.Errorf("Explain did not show raw 8 GiB room for pre-capacity rejected draining-box:\n%s", line)
			}
		}
	}

	j := ExplainJSON(ok, rej, need)
	if len(j.Candidates) != 2 {
		t.Fatalf("ExplainJSON candidates = %d, want 2", len(j.Candidates))
	}
	if j.Candidates[0].Host != "reserved-out" || j.Candidates[0].RoomBytes != 0 {
		t.Errorf("ExplainJSON reserved-out RoomBytes = %d, want 0", j.Candidates[0].RoomBytes)
	}
	if j.Candidates[1].Host != "draining-box" || j.Candidates[1].RoomBytes != 8*gib {
		t.Errorf("ExplainJSON draining-box RoomBytes = %d, want %d", j.Candidates[1].RoomBytes, 8*gib)
	}
}

func TestPlacementsScopedToStoreAndUseStoreClock(t *testing.T) {
	defaultCache := filepath.Join(t.TempDir(), "default-cache")
	t.Setenv("XDG_CACHE_HOME", defaultCache)

	fixedNow := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	st := NewStore(Roots{
		ConfigDir: filepath.Join(t.TempDir(), "cfg"),
		StateDir:  filepath.Join(t.TempDir(), "state"),
		CacheDir:  filepath.Join(t.TempDir(), "store-cache"),
		Now:       func() time.Time { return fixedNow },
	})
	ctx := WithStore(context.Background(), st)

	p, err := ReservePlacement(ctx, "box-a", 4*gib)
	if err != nil {
		t.Fatalf("ReservePlacement: %v", err)
	}
	if !p.At.Equal(fixedNow) {
		t.Errorf("placement At = %v, want store clock %v", p.At, fixedNow)
	}
	if _, err := os.Stat(filepath.Join(defaultCache, "placements.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ReservePlacement wrote to default cache dir instead of injected Store: %v", err)
	}
	fi, err := os.Stat(st.placementsPath())
	if err != nil {
		t.Fatalf("stat store placements.json: %v", err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("placements.json mode = %o, want 0600", fi.Mode().Perm())
	}

	got, err := LoadPlacements(ctx)
	if err != nil || len(got) != 1 || got[0].ID != p.ID {
		t.Fatalf("LoadPlacements = %+v, err=%v", got, err)
	}
	if err := CancelPlacement(ctx, p.ID); err != nil {
		t.Fatalf("CancelPlacement: %v", err)
	}
	got, err = LoadPlacements(ctx)
	if err != nil || len(got) != 0 {
		t.Fatalf("LoadPlacements after cancel = %+v, err=%v", got, err)
	}
}

func TestNoPoolHostErrorUsesStructuredRejectCodes(t *testing.T) {
	s := DefaultSettings()
	s.Placement.Wake = WakeNever
	need := api.Need{Memory: 4 * gib, MinLevel: api.LevelMicroVM}

	// Even with arbitrary custom Reason text, RejectCode drives wake_refused.
	err := noPoolHostError(need, []Candidate{{
		Host:       Host{Name: "sleepy"},
		Verdict:    "skipped",
		Reason:     "custom text without wake substring",
		RejectCode: rejectWakeOff,
	}}, s, false)
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "wake_refused" {
		t.Fatalf("wake_off err = %v, want wake_refused", err)
	}

	// RejectCode == rejectNoRoom populates NoRoomData regardless of Reason wording.
	err = noPoolHostError(need, []Candidate{{
		Host:               Host{Name: "tight"},
		Verdict:            "skipped",
		Reason:             "custom room message",
		RejectCode:         rejectNoRoom,
		EffectiveRoom:      2 * gib,
		EffectiveRoomKnown: true,
	}}, DefaultSettings(), true)
	if !errors.As(err, &ue) || ue.Code != api.CodeNoRoom {
		t.Fatalf("no_room err = %v, want no_room", err)
	}
	var data api.NoRoomData
	if err := json.Unmarshal(ue.Data, &data); err != nil || data.Avail != 2*gib || data.Needed != 4*gib {
		t.Fatalf("NoRoomData = %+v (err=%v), want Avail=2GiB Needed=4GiB", data, err)
	}
}

func TestPlaceUsesReqStoreWithoutWithStoreContext(t *testing.T) {
	defaultCache := filepath.Join(t.TempDir(), "default-cache")
	t.Setenv("XDG_CACHE_HOME", defaultCache)

	st := newIsolatedTestStore(t)
	hosts := []Host{{Name: "box-a", SSH: "box-a"}}
	req := PlaceRequest{
		Settings: DefaultSettings(),
		Need:     api.Need{Memory: 4 * gib, MinLevel: api.LevelMicroVM},
		Store:    st,
	}
	hooks := PlaceHooks{
		FetchFacts: func(_ context.Context, _ []Host, _ time.Duration) map[string]FactsResult {
			return map[string]FactsResult{
				"box-a": {
					Host:  hosts[0],
					Awake: true,
					Facts: &api.HostFacts{Arch: "amd64", Level: api.LevelMicroVM, Room: 16 * gib, DiskFree: 20 * gib},
				},
			}
		},
	}
	// Pass plain context.Background() without WithStore.
	out, err := Place(context.Background(), hosts, req, hooks)
	if err != nil {
		t.Fatalf("Place: %v", err)
	}
	if out.ReservationID == "" {
		t.Fatal("expected non-empty ReservationID")
	}
	if _, err := os.Stat(st.placementsPath()); err != nil {
		t.Fatalf("expected placements.json in req.Store: %v", err)
	}
	if _, err := os.Stat(DefaultStore().placementsPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Place leaked placements.json into DefaultStore: %v", err)
	}
}

func TestPlacementsReturnsReadAndDecodeErrorsWithoutOverwriting(t *testing.T) {
	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)
	p := st.placementsPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	const corrupt = "{corrupt json"
	if err := os.WriteFile(p, []byte(corrupt), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.LoadPlacements(ctx); err == nil {
		t.Fatal("LoadPlacements succeeded on corrupt JSON")
	}
	if _, err := st.ReservePlacement(ctx, "box-a", 4*gib); err == nil {
		t.Fatal("ReservePlacement succeeded on corrupt JSON")
	}
	gotBytes, err := os.ReadFile(p)
	if err != nil || string(gotBytes) != corrupt {
		t.Fatalf("corrupt placements.json was overwritten: got=%q err=%v", gotBytes, err)
	}
	// Oversized file must also fail cleanly.
	big := make([]byte, maxPlacementsBytes+32)
	for i := range big {
		big[i] = ' '
	}
	if err := os.WriteFile(p, big, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.LoadPlacements(ctx); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("LoadPlacements on oversized file = %v, want size-limit error", err)
	}

	// Writing more than maxPlacementsBytes trims only the oldest non-in-flight
	// penalty entries so active reservations survive and the file stays readable.
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	stBounded := NewStore(Roots{
		ConfigDir: filepath.Join(t.TempDir(), "cfg"),
		StateDir:  filepath.Join(t.TempDir(), "state"),
		CacheDir:  filepath.Join(t.TempDir(), "cache"),
		Now:       func() time.Time { return now },
	})
	if err := os.MkdirAll(stBounded.CacheDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	// Seed >1 MiB of entries: 1500 old penalty-only entries (>60s) + 2 active in-flight (<60s).
	entries := make([]Placement, 0, 1502)
	longHost := strings.Repeat("h", 600)
	for i := range 1500 {
		entries = append(entries, Placement{
			ID:     "old-" + strings.Repeat("0", 4) + string(rune('a'+i%26)),
			Host:   longHost,
			Memory: 4 * gib,
			At:     now.Add(-5*time.Minute + time.Duration(i)*time.Millisecond),
		})
	}
	entries = append(entries,
		Placement{ID: "active-1", Host: "box-a", Memory: 4 * gib, At: now.Add(-10 * time.Second)},
		Placement{ID: "active-2", Host: "box-b", Memory: 8 * gib, At: now.Add(-5 * time.Second)},
	)
	if err := stBounded.writePlacementsUnlocked(ctx, entries, now); err != nil {
		t.Fatalf("writePlacementsUnlocked(history overflow): %v", err)
	}
	fi, err := os.Stat(stBounded.placementsPath())
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() > maxPlacementsBytes {
		t.Fatalf("placements.json size = %d, want <= %d", fi.Size(), maxPlacementsBytes)
	}
	loaded, err := stBounded.LoadPlacements(ctx)
	if err != nil {
		t.Fatalf("LoadPlacements after bounded write: %v", err)
	}
	if len(loaded) >= len(entries) {
		t.Fatalf("expected oldest history entries to be trimmed: got %d of %d", len(loaded), len(entries))
	}
	var sawActive1, sawActive2 bool
	for _, e := range loaded {
		if e.ID == "active-1" {
			sawActive1 = true
		}
		if e.ID == "active-2" {
			sawActive2 = true
		}
	}
	if !sawActive1 || !sawActive2 {
		t.Fatalf("active reservations lost during trim: active-1=%v active-2=%v", sawActive1, sawActive2)
	}

	// If active in-flight reservations alone exceed maxPlacementsBytes, refuse
	// rather than silently evicting them or writing an unreadable file.
	prevData, err := os.ReadFile(stBounded.placementsPath())
	if err != nil {
		t.Fatal(err)
	}
	tooManyActive := make([]Placement, 1500)
	for i := range tooManyActive {
		tooManyActive[i] = Placement{
			ID:     "act",
			Host:   strings.Repeat("a", 800),
			Memory: 4 * gib,
			At:     now.Add(-5 * time.Second),
		}
	}
	err = stBounded.writePlacementsUnlocked(ctx, tooManyActive, now)
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "placements_full" || ue.Kind != KindRefused {
		t.Fatalf("writePlacementsUnlocked(active overflow) = %v, want placements_full/KindRefused", err)
	}
	afterData, err := os.ReadFile(stBounded.placementsPath())
	if err != nil || string(afterData) != string(prevData) {
		t.Fatalf("active overflow modified existing placements.json")
	}
}

func TestPlaceReportsCancelPlacementFailureInsteadOfSilentlyRetrying(t *testing.T) {
	st := newIsolatedTestStore(t)
	hosts := []Host{
		{Name: "box-a", SSH: "box-a"},
		{Name: "box-b", SSH: "box-b"},
	}
	req := PlaceRequest{
		Settings: DefaultSettings(),
		Need:     api.Need{Memory: 4 * gib, MinLevel: api.LevelMicroVM},
		Store:    st,
	}
	starts := 0
	hooks := PlaceHooks{
		FetchFacts: func(_ context.Context, _ []Host, _ time.Duration) map[string]FactsResult {
			return map[string]FactsResult{
				"box-a": {Host: hosts[0], Awake: true, Facts: &api.HostFacts{Arch: "amd64", Level: api.LevelMicroVM, Room: 16 * gib, DiskFree: 20 * gib}},
				"box-b": {Host: hosts[1], Awake: true, Facts: &api.HostFacts{Arch: "amd64", Level: api.LevelMicroVM, Room: 16 * gib, DiskFree: 20 * gib}},
			}
		},
		Start: func(_ context.Context, _ Candidate) (*Session, error) {
			starts++
			// Corrupt placements.json right before failure so CancelPlacement fails.
			if err := os.WriteFile(st.placementsPath(), []byte("{broken"), 0o600); err != nil {
				t.Fatal(err)
			}
			return nil, &UserError{Msg: "not enough room", Hint: "try another host", Code: api.CodeNoRoom}
		},
	}
	_, err := Place(context.Background(), hosts, req, hooks)
	if err == nil {
		t.Fatal("Place succeeded despite start + cancel placement failure")
	}
	if starts != 1 {
		t.Fatalf("Place retried %d times after CancelPlacement failed, want 1", starts)
	}
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != api.CodeNoRoom {
		t.Fatalf("combined err lost original no_room UserError: %v", err)
	}
	if !strings.Contains(err.Error(), "cancel placement reservation") {
		t.Fatalf("combined err = %q, want cancel placement reservation detail", err.Error())
	}
}
