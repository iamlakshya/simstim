package tui

import (
	"fmt"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

func TestRowsCacheZeroAllocsOnMoveSelAndRebuildsOnChange(t *testing.T) {
	be := newFakeBackend()
	be.hosts = []client.Host{{Name: "box", SSH: "dev@box"}}
	list := make([]client.Session, 300)
	for i := range list {
		list[i] = client.Session{
			ID:    fmt.Sprintf("s%07d", i),
			Name:  fmt.Sprintf("work-%03d", i),
			Agent: "claude",
			Cwd:   "/work/app",
			State: api.StateIdle,
			Alive: true,
			Since: now.Add(-time.Duration(i) * time.Minute),
		}
	}
	be.state["box"] = &fakeHost{sessions: list}
	hs := newHarness(t, be, 120, 36)
	hs.key("enter") // open box

	// Warm the cache once.
	rows1 := hs.m.rows()
	if len(rows1) != 300 {
		t.Fatalf("len(rows) = %d, want 300", len(rows1))
	}

	// Navigation must hit the cached slice with 0 heap allocations even with 300 sessions.
	allocs := testing.AllocsPerRun(50, func() {
		hs.m.moveSel(1)
		hs.m.moveSel(-1)
	})
	if allocs != 0 {
		t.Fatalf("moveSel allocated %.1f times/op with cached rows, want 0", allocs)
	}

	// Changing hideExited invalidates the cache immediately.
	h := hs.m.hostByName("box")
	h.sessions = append(h.sessions, client.Session{ID: "ended123", Name: "done", State: api.StateExited, Alive: false})
	if got := len(hs.m.rows()); got != 301 {
		t.Fatalf("len(rows) after adding exited session = %d, want 301", got)
	}
	hs.m.hideExited = true
	if got := len(hs.m.rows()); got != 300 {
		t.Fatalf("len(rows) after hideExited=true = %d, want 300", got)
	}
}

func TestTracesAndActivityPrunedOnDisappearedSessionsAndRemovedHost(t *testing.T) {
	be := newFakeBackend()
	be.hosts = []client.Host{{Name: "box", SSH: "dev@box"}}
	sessions := make([]client.Session, 20)
	for i := range sessions {
		sessions[i] = client.Session{
			ID:             fmt.Sprintf("a%07d", i),
			Name:           fmt.Sprintf("sess-%d", i),
			State:          api.StateWorking,
			Alive:          true,
			LastActivityAt: now.Add(-2 * time.Second),
		}
	}
	be.state["box"] = &fakeHost{sessions: sessions}
	hs := newHarness(t, be, 100, 24)

	h := hs.m.hostByName("box")
	for _, s := range sessions {
		hs.m.onActivity(activityMsg{key: sessKey{"box", s.ID}, text: "working"})
	}
	if len(hs.m.traces["box"]) != 20 || len(hs.m.activity["box"]) != 20 || len(hs.m.hostTraces["box"]) == 0 {
		t.Fatalf("initial state: traces=%d activity=%d hostTraces=%d", len(hs.m.traces["box"]), len(hs.m.activity["box"]), len(hs.m.hostTraces["box"]))
	}

	// Rendering hostTrace must NOT insert aggregate keys into m.traces.
	beforeTraces := len(hs.m.traces["box"])
	_ = hs.m.hostTrace(h)
	if len(hs.m.traces["box"]) != beforeTraces {
		t.Fatalf("hostTrace mutated m.traces[box]: %d -> %d", beforeTraces, len(hs.m.traces["box"]))
	}
	if _, leaked := hs.m.traces["box"][""]; leaked {
		t.Fatal("hostTrace inserted aggregate key into m.traces[box]")
	}

	// Unrelated host traces survive pruning and removal of "box".
	hs.m.setSessionTrace("other", "o1", []time.Time{now.Add(-time.Second)})
	hs.m.setSessionActivity("other", "o1", activity{text: "idle"})

	// Refresh with an empty session list prunes all vanished sessions on "box" only.
	hs.m.noteActivity(h, nil)
	if len(hs.m.traces["box"]) != 0 || len(hs.m.activity["box"]) != 0 || len(hs.m.hostTraces["box"]) != 0 {
		t.Fatalf("after empty list: traces=%d activity=%d hostTraces=%d, want all 0",
			len(hs.m.traces["box"]), len(hs.m.activity["box"]), len(hs.m.hostTraces["box"]))
	}
	if len(hs.m.traces["other"]) != 1 || len(hs.m.activity["other"]) != 1 {
		t.Fatalf("empty list on box disturbed unrelated host: traces=%d activity=%d", len(hs.m.traces["other"]), len(hs.m.activity["other"]))
	}
	if hs.m.tracing() {
		t.Fatal("m.tracing() remained true after all sessions on box disappeared")
	}

	// Re-populate and remove the host: removeHost must purge all state for "box" only.
	hs.m.noteActivity(h, sessions[:5])
	hs.m.onActivity(activityMsg{key: sessKey{"box", sessions[0].ID}, text: "running"})
	hs.m.removeHost("box")
	if len(hs.m.traces["box"]) != 0 || len(hs.m.activity["box"]) != 0 || len(hs.m.hostTraces["box"]) != 0 {
		t.Fatalf("after removeHost: traces=%d activity=%d hostTraces=%d, want all 0",
			len(hs.m.traces["box"]), len(hs.m.activity["box"]), len(hs.m.hostTraces["box"]))
	}
	if len(hs.m.traces["other"]) != 1 || len(hs.m.activity["other"]) != 1 {
		t.Fatalf("removeHost(box) disturbed unrelated host: traces=%d activity=%d", len(hs.m.traces["other"]), len(hs.m.activity["other"]))
	}
}

func TestPickerMatchesCachedAcrossNavigation(t *testing.T) {
	const alpha = "abcdefghijklmnopqrstuvwxyz234567"
	rows := make([]PickRow, 200)
	for i := range rows {
		id := fmt.Sprintf("p2aaaa%c%c", alpha[(i/32)%32], alpha[i%32])
		rows[i] = PickRow{
			Host:    "box",
			Session: client.Session{ID: id, Name: fmt.Sprintf("task-%03d", i), State: api.StateIdle, Alive: true},
		}
	}
	p := newPicker("Pick", rows, func() time.Time { return now })
	p.filter = []rune("task-1")
	first := p.matches()
	if len(first) == 0 {
		t.Fatal("expected non-empty filtered picker matches")
	}

	allocs := testing.AllocsPerRun(50, func() {
		p.cur++
		p.scroll()
		_, _ = p.selected()
		_ = p.matches()
	})
	if allocs != 0 {
		t.Fatalf("picker navigation allocated %.1f times/op with cached matches, want 0", allocs)
	}
}

func TestRowsCacheRefreshesAfterInFlightSettingsReloadAndHostUpdate(t *testing.T) {
	baseSettings := client.DefaultSettings()
	baseSettings.Network.Unknown = "ask"
	host := client.Host{Name: "box", SSH: "dev@box"}
	sess := client.Session{
		ID:    "a2aaaaaa",
		Name:  "walled",
		Agent: "claude",
		State: api.StateIdle,
		Alive: true,
		Wall:  &api.WallInfo{Level: api.LevelProcess},
	}
	_, _, baseHash, err := client.SessionConfigLayers(baseSettings, &host, sess)
	if err != nil || baseHash == "" {
		t.Fatalf("SessionConfigLayers(base): hash=%q err=%v", baseHash, err)
	}
	sess.LayersHash = baseHash

	be := newFakeBackend()
	be.customSettings = &baseSettings
	be.hosts = []client.Host{host}
	be.state["box"] = &fakeHost{sessions: []client.Session{sess}}
	hs := newHarness(t, be, 100, 24)
	hs.key("enter") // open box

	// Initial cached rows show no drift.
	rowsBefore := hs.m.rows()
	if len(rowsBefore) != 1 || rowsBefore[0].policyDrifted {
		t.Fatalf("initial rows = %+v, want 1 non-drifted row", rowsBefore)
	}

	// Start an async settings reload with updated policy settings, render while
	// the reload is in flight, then deliver the settingsMsg.
	updatedSettings := baseSettings
	updatedSettings.Network.Unknown = "deny"
	be.mu.Lock()
	be.customSettings = &updatedSettings
	be.mu.Unlock()

	reloadCmd := hs.m.reloadSettingsCmd()
	rowsInFlight := hs.m.rows()
	if len(rowsInFlight) != 1 || rowsInFlight[0].policyDrifted {
		t.Fatalf("in-flight rows = %+v, want 1 non-drifted row before settingsMsg arrives", rowsInFlight)
	}
	hs.send(reloadCmd())
	rowsAfter := hs.m.rows()
	if len(rowsAfter) != 1 || !rowsAfter[0].policyDrifted {
		t.Fatalf("rows after async settingsMsg = %+v, want policyDrifted=true", rowsAfter)
	}

	// Updating h.host via wizard.onSandboxSaved or addHost must also invalidate rowCache.
	_, _, updatedHash, err := client.SessionConfigLayers(updatedSettings, &host, sess)
	if err != nil || updatedHash == "" {
		t.Fatalf("SessionConfigLayers(updated): hash=%q err=%v", updatedHash, err)
	}
	h := hs.m.hostByName("box")
	h.sessions[0].LayersHash = updatedHash
	h.changes++
	if rowsReset := hs.m.rows(); len(rowsReset) != 1 || rowsReset[0].policyDrifted {
		t.Fatalf("rows after matching hash = %+v, want policyDrifted=false", rowsReset)
	}

	driftedHost := host
	driftedHost.Network = &client.PolicyNetwork{Unknown: "allow"}
	wz := newWizard()
	wz.host = driftedHost
	wz.step = wzSandboxes
	wz.run = true
	wz.seq = 3
	hs.m.modal = wz
	_ = wz.onSandboxSaved(hs.m, sandboxSavedMsg{owner: wz, seq: 3, host: driftedHost})
	if rowsSaved := hs.m.rows(); len(rowsSaved) != 1 || !rowsSaved[0].policyDrifted {
		t.Fatalf("rows after onSandboxSaved host update = %+v, want policyDrifted=true", rowsSaved)
	}

	_ = hs.m.addHost(host, nil, nil)
	if rowsAddHost := hs.m.rows(); len(rowsAddHost) != 1 || rowsAddHost[0].policyDrifted {
		t.Fatalf("rows after addHost host update = %+v, want policyDrifted=false", rowsAddHost)
	}
}

func TestSessionCountsZeroAllocsAndTracksUpdates(t *testing.T) {
	be := newFakeBackend()
	be.hosts = []client.Host{{Name: "box", SSH: "dev@box"}}
	list := make([]client.Session, 300)
	for i := range list {
		st := api.StateIdle
		switch i {
		case 0, 150:
			st = api.StateNeedsInput
		case 299:
			st = api.StateWorking
		}
		list[i] = client.Session{
			ID:    fmt.Sprintf("c%07d", i),
			Name:  fmt.Sprintf("sess-%03d", i),
			Agent: "claude",
			State: st,
			Alive: true,
		}
	}
	be.state["box"] = &fakeHost{sessions: list}
	hs := newHarness(t, be, 120, 36)
	h := hs.m.hostByName("box")

	// Warm once and verify counts.
	if got := hs.m.needYou(); got != 2 {
		t.Fatalf("needYou() = %d, want 2", got)
	}
	if !hs.m.needSpin() {
		t.Fatal("needSpin() = false, want true")
	}

	allocs := testing.AllocsPerRun(50, func() {
		_ = hs.m.needYou()
		_ = hs.m.needSpin()
		_ = hs.m.needCount(h)
	})
	if allocs != 0 {
		t.Fatalf("cached session count checks allocated %.1f times/op, want 0", allocs)
	}

	// Clearing all session states to idle updates cached counts immediately.
	for i := range h.sessions {
		h.sessions[i].State = api.StateIdle
	}
	if got := hs.m.needYou(); got != 0 {
		t.Fatalf("needYou() after idling = %d, want 0", got)
	}
	if hs.m.needSpin() {
		t.Fatal("needSpin() after idling = true, want false")
	}
}

func TestSearchResultsCachedWithZeroAllocs(t *testing.T) {
	be := newFakeBackend()
	be.hosts = []client.Host{{Name: "box", SSH: "dev@box"}}
	list := make([]client.Session, 200)
	for i := range list {
		list[i] = client.Session{
			ID:         fmt.Sprintf("q%07d", i),
			Name:       fmt.Sprintf("feature-%03d", i),
			Agent:      "claude",
			Cwd:        "/work/app",
			State:      api.StateIdle,
			Alive:      true,
			LayersHash: "0000000000000000000000000000000000000000000000000000000000000000",
			Wall:       &api.WallInfo{Level: api.LevelProcess},
		}
	}
	be.state["box"] = &fakeHost{sessions: list}
	hs := newHarness(t, be, 120, 36)
	hs.key("/")
	hs.typeText("feature-1")

	first := hs.m.results()
	if len(first) == 0 {
		t.Fatal("expected non-empty search results")
	}
	allocs := testing.AllocsPerRun(50, func() {
		_ = hs.m.results()
	})
	if allocs != 0 {
		t.Fatalf("cached results() allocated %.1f times/op, want 0", allocs)
	}

	// Query change rebuilds cache immediately.
	hs.typeText("99")
	if got := len(hs.m.results()); got != 1 {
		t.Fatalf("len(results) for feature-199 = %d, want 1", got)
	}
}

func TestHostTraceBoundedByBucketCount(t *testing.T) {
	be := newFakeBackend()
	be.hosts = []client.Host{{Name: "box", SSH: "dev@box"}}
	hs := newHarness(t, be, 100, 24)

	traces := make(map[sessKey][]time.Time, 200)
	var wantLatest time.Time
	for i := range 200 {
		k := sessKey{"box", fmt.Sprintf("t%07d", i)}
		ev := make([]time.Time, 10)
		for j := range 10 {
			ts := now.Add(-traceKeep + time.Duration(j*4)*time.Second + time.Duration(i*17)*time.Millisecond)
			ev[j] = ts
			if ts.After(wantLatest) {
				wantLatest = ts
			}
		}
		traces[k] = ev
	}
	hs.m.seedTraces(traces)

	maxBuckets := int(traceKeep/traceBucket) + 2
	if got := len(hs.m.hostTraces["box"]); got == 0 || got > maxBuckets {
		t.Fatalf("len(hostTraces[box]) = %d, want 1..%d", got, maxBuckets)
	}
	if !hs.m.traceIdx.latest.Equal(wantLatest) {
		t.Fatalf("traceIdx.latest = %v, want exact latest %v", hs.m.traceIdx.latest, wantLatest)
	}
}

func TestPickerRenderWorkIndependentOfTotalMatchCount(t *testing.T) {
	const alpha = "abcdefghijklmnopqrstuvwxyz234567"
	makeRows := func(n int) []PickRow {
		rows := make([]PickRow, n)
		for i := range rows {
			id := fmt.Sprintf("r2aa%c%c%c%c", alpha[(i/1024)%32], alpha[(i/32)%32], alpha[i%32], alpha[(i*7)%32])
			rows[i] = PickRow{
				Host:    "box",
				Session: client.Session{ID: id, Name: fmt.Sprintf("task-%04d", i), Agent: "claude", State: api.StateIdle, Alive: true},
			}
		}
		return rows
	}

	small := newPicker("Pick", makeRows(20), func() time.Time { return now })
	large := newPicker("Pick", makeRows(500), func() time.Time { return now })
	// Warm match caches once.
	_ = small.matches()
	_ = large.matches()

	smallAllocs := testing.AllocsPerRun(20, func() { _ = small.render() })
	largeAllocs := testing.AllocsPerRun(20, func() { _ = large.render() })
	if largeAllocs > smallAllocs+5 {
		t.Fatalf("picker.render() allocs scaled with total rows: small(20)=%.1f large(500)=%.1f", smallAllocs, largeAllocs)
	}
}

func TestSessionsViewUsesCachedRowMetadataAndConstantLookup(t *testing.T) {
	be := newFakeBackend()
	be.hosts = []client.Host{{Name: "box", SSH: "dev@box"}}
	list := make([]client.Session, 300)
	for i := range list {
		var w *api.WallInfo
		if i == 299 {
			w = &api.WallInfo{Level: api.LevelGVisor}
		}
		list[i] = client.Session{
			ID:    fmt.Sprintf("v%07d", i),
			Name:  fmt.Sprintf("sess-%03d", i),
			Agent: "claude",
			Cwd:   "/work/app",
			State: api.StateIdle,
			Alive: true,
			Since: now.Add(-time.Duration(i) * time.Minute),
			Wall:  w,
		}
	}
	be.state["box"] = &fakeHost{sessions: list}
	hs := newHarness(t, be, 120, 24)
	hs.key("enter")
	rows, count, hasWall := hs.m.rowsMeta()
	if count != 300 || !hasWall || len(rows) != 300 {
		t.Fatalf("rowsMeta = (len=%d count=%d hasWall=%v), want (300, 300, true)", len(rows), count, hasWall)
	}
	if rows[0].ordinal != 1 || rows[299].ordinal != 300 {
		t.Fatalf("ordinals = (%d, %d), want (1, 300)", rows[0].ordinal, rows[299].ordinal)
	}
	// Scroll near the end and select the last row.
	hs.m.selIdx = 299
	hs.m.sel = rows[299].key()
	hs.m.scrollTo()
	h, s := hs.m.selectedPair()
	if h == nil || s == nil || s.ID != rows[299].s.ID {
		t.Fatalf("selectedPair = (%v, %v), want %s", h, s, rows[299].s.ID)
	}
	allocs := testing.AllocsPerRun(50, func() {
		_, _, _ = hs.m.rowsMeta()
		_, _ = hs.m.selectedPair()
	})
	if allocs != 0 {
		t.Fatalf("cached rowsMeta+selectedPair allocated %.1f times/op, want 0", allocs)
	}
	v := hs.m.sessionsView(116)
	if len(v.rows) != hs.m.listRoom() {
		t.Fatalf("rendered %d rows, want visible window %d", len(v.rows), hs.m.listRoom())
	}

	// Returning to scrHosts with m.want set while rowCache.byKey still holds
	// prior scrSessions entries must not panic in syncSel and must preserve m.want.
	wantKey := rows[299].key()
	hs.m.want = wantKey
	hs.m.backToHosts()
	if hs.m.screen != scrHosts || hs.m.sel != (sessKey{}) || hs.m.selIdx != 0 || hs.m.want != wantKey {
		t.Fatalf("after backToHosts with want: screen=%v sel=%+v selIdx=%d want=%+v", hs.m.screen, hs.m.sel, hs.m.selIdx, hs.m.want)
	}

	// Removing the actively viewed host while rowCache.byKey is populated and
	// m.autoSel is false must not panic in syncSel.
	hs.key("enter")
	hs.m.want = sessKey{}
	hs.m.autoSel = false
	hs.m.sel = wantKey
	_ = hs.m.rows()
	_ = hs.m.removeHost("box")
	if hs.m.screen != scrHosts || hs.m.sel != (sessKey{}) || hs.m.selIdx != 0 {
		t.Fatalf("after removeHost on active host: screen=%v sel=%+v selIdx=%d", hs.m.screen, hs.m.sel, hs.m.selIdx)
	}
}
