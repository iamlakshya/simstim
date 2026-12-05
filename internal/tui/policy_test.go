package tui

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

func policyTestBackend() *fakeBackend {
	be := labBackend()
	st := be.state["atlas-dev"]
	// Make auth-refactor (s4) a walled session holding a network request.
	for i := range st.sessions {
		if st.sessions[i].ID == "s4" {
			st.sessions[i].State = api.StateNeedsInput
			st.sessions[i].Source = api.NetworkSource
			st.sessions[i].Reason = "wants api.example.com:443"
			st.sessions[i].Wall = &api.WallInfo{Level: api.LevelProcess, Driver: api.LevelProcess}
			st.sessions[i].Held = []string{"api.example.com:443"}
		}
	}
	st.policySnap = map[string]api.PolicySnapshot{
		"s4": {
			Version:      api.PolicySnapshotVersion,
			Revision:     1,
			Session:      "atlas-dev/s4",
			Level:        api.LevelProcess,
			Preset:       "balanced",
			Unknown:      "ask",
			Profile:      "web",
			Repo:         "github.com/acme/app",
			Hold:         "20s",
			AskOpen:      "5m",
			RefusalLimit: api.HoldRefusalLimit,
			Held: []api.HeldRequest{
				{
					ID:          "h1",
					Host:        "api.example.com",
					Port:        443,
					Waiting:     2,
					OpenedAt:    now.Add(-10 * time.Second),
					ExpiresAt:   now.Add(4*time.Minute + 50*time.Second),
					Registrable: "example.com",
				},
				{
					ID:          "h2",
					Host:        "xn--mnchen-3ya.de",
					Port:        443,
					Waiting:     0,
					OpenedAt:    now.Add(-30 * time.Second),
					ExpiresAt:   now.Add(4*time.Minute + 30*time.Second),
					Registrable: "xn--mnchen-3ya.de",
					UnicodeHost: "münchen.de",
				},
			},
			Rules: []api.PolicyRule{
				{
					ID:        "g111111",
					Action:    "allow",
					Door:      api.DefaultPolicyDoor,
					Target:    "api.stripe.com",
					Layer:     "session",
					Removable: true,
				},
				{
					ID:        "g222222",
					Action:    "allow",
					Door:      api.DefaultPolicyDoor,
					Target:    "registry.npmjs.org",
					Layer:     "preset:balanced",
					Removable: false,
				},
			},
		},
	}
	return be
}

func TestSessionDetailShowsHeldNetworkPromptAndPolicyHint(t *testing.T) {
	hs := newHarness(t, policyTestBackend(), 100, 24)
	hs.key("enter")
	screen := plainScreen(hs.m)
	if !strings.Contains(screen, "● wants api.example.com:443") {
		t.Fatalf("detail line missing held host reason:\n%s", screen)
	}
	if !strings.Contains(screen, "p policy") {
		t.Fatalf("detail line missing 'p policy' hint:\n%s", screen)
	}
}

func TestPolicySheetRenderActionsAndGuards(t *testing.T) {
	be := policyTestBackend()
	hs := newHarness(t, be, 100, 24)
	hs.key("enter")
	hs.key("p")

	screen := plainScreen(hs.m)
	// Header shows level, preset, unknown, profile.
	for _, want := range []string{
		"Policy · auth-refactor",
		"process · balanced · ask · web",
		"Held requests",
		"h1",
		"api.example.com:443",
		"2 waiting",
		"h2",
		"münchen.de (xn--mnchen-3ya.de:443)",
		"waiting for retry",
		"Rules · net",
		"api.stripe.com",
		"registry.npmjs.org",
	} {
		if !strings.Contains(screen, want) {
			t.Errorf("policy sheet missing %q:\n%s", want, screen)
		}
	}
	// Held requests must appear before ordinary rules.
	if strings.Index(screen, "api.example.com:443") > strings.Index(screen, "api.stripe.com") {
		t.Errorf("held requests must render before ordinary rules:\n%s", screen)
	}
	// Sheet must never offer "all sessions".
	if strings.Contains(strings.ToLower(screen), "all sessions") {
		t.Errorf("policy sheet must never offer 'all sessions':\n%s", screen)
	}

	// Delete on a held row must NOT remove any ordinary rule (ux-spec 8).
	hs.key("delete")
	hs.key("backspace")
	for _, c := range be.callList() {
		if strings.HasPrefix(c, "policy.rm") {
			t.Fatalf("delete on held row unexpectedly removed rule: %v", be.callList())
		}
	}

	// 'o' allows h1 once.
	hs.key("o")
	if calls := be.callList(); !strings.Contains(strings.Join(calls, "\n"), "hold.answer atlas-dev s4 h1 once") {
		t.Fatalf("expected hold.answer once for h1, got calls=%v", calls)
	}

	// Now h2 is selected; 'r' saves repository rule and allows session.
	hs.key("r")
	joined := strings.Join(be.callList(), "\n")
	if !strings.Contains(joined, "policy-config repo:github.com/acme/app allow xn--mnchen-3ya.de") {
		t.Fatalf("expected repo config rule save on 'r', got calls=%v", be.callList())
	}
	if !strings.Contains(joined, "hold.answer atlas-dev s4 h2 session") {
		t.Fatalf("expected hold.answer session on 'r', got calls=%v", be.callList())
	}

	// Move to removable rule api.stripe.com and press delete to revoke it.
	hs.key("delete")
	joined = strings.Join(be.callList(), "\n")
	if !strings.Contains(joined, "policy.rm atlas-dev s4 g111111") {
		t.Fatalf("expected policy.rm for g111111 on delete, got calls=%v", be.callList())
	}

	// Esc closes the sheet.
	hs.key("esc")
	if hs.m.modal != nil {
		t.Fatalf("esc did not close policy sheet: %T", hs.m.modal)
	}
}

func TestPolicySheetProfileRefuseAndPauseBanner(t *testing.T) {
	be := policyTestBackend()
	st := be.state["atlas-dev"]
	snap := st.policySnap["s4"]
	snap.Refusals = 4
	st.policySnap["s4"] = snap

	hs := newHarness(t, be, 100, 24)
	hs.key("enter", "p")

	// 'f' allows h1 for the session's profile.
	hs.key("f")
	joined := strings.Join(be.callList(), "\n")
	if !strings.Contains(joined, "policy-config profile:web allow api.example.com") {
		t.Fatalf("expected profile config rule save on 'f', got %v", be.callList())
	}

	// 'x' refuses h2 (5th refusal -> AskPaused becomes true and banner shows).
	hs.key("x")
	screen := plainScreen(hs.m)
	if !strings.Contains(screen, "Paused asking after 5 refusals in 10m") {
		t.Fatalf("expected 5-refusal pause banner:\n%s", screen)
	}
}

func TestPolicySheetSelectionFollowsOpaqueIDAndNeverMergesMatchingLabels(t *testing.T) {
	be := policyTestBackend()
	st := be.state["atlas-dev"]
	st.policySnap["s4"] = api.PolicySnapshot{
		Version:      api.PolicySnapshotVersion,
		Revision:     2,
		Session:      "atlas-dev/s4",
		Level:        api.LevelProcess,
		Preset:       api.DefaultSandboxPreset,
		Unknown:      "ask",
		RefusalLimit: api.HoldRefusalLimit,
		Held: []api.HeldRequest{
			{ID: "h10", Host: "same.example", Port: 443, Waiting: 1, ExpiresAt: now.Add(4 * time.Minute)},
			{ID: "h11", Host: "same.example", Port: 443, Waiting: 0, ExpiresAt: now.Add(3 * time.Minute)},
		},
	}

	hs := newHarness(t, be, 100, 24)
	hs.key("enter", "p")

	// Both rows with identical host:port must render separately with distinct opaque IDs.
	screen := plainScreen(hs.m)
	if !strings.Contains(screen, "h10") || !strings.Contains(screen, "h11") {
		t.Fatalf("matching labels merged or dropped:\n%s", screen)
	}

	// Select h11, then reverse row order on refresh -> selection must stay on h11.
	hs.key("down")
	ps, ok := hs.m.modal.(*policySheet)
	if !ok || ps.selID != "h11" {
		t.Fatalf("selected ID before refresh = %q, want h11", ps.selID)
	}

	st.policySnap["s4"] = api.PolicySnapshot{
		Version:      api.PolicySnapshotVersion,
		Revision:     3,
		Session:      "atlas-dev/s4",
		Level:        api.LevelProcess,
		Preset:       api.DefaultSandboxPreset,
		Unknown:      "ask",
		RefusalLimit: api.HoldRefusalLimit,
		Held: []api.HeldRequest{
			{ID: "h11", Host: "same.example", Port: 443, Waiting: 0, ExpiresAt: now.Add(3 * time.Minute)},
			{ID: "h10", Host: "same.example", Port: 443, Waiting: 1, ExpiresAt: now.Add(4 * time.Minute)},
		},
	}
	hs.key("ctrl+r")
	if ps.sel != 0 || ps.selID != "h11" {
		t.Fatalf("selection after reorder = idx=%d id=%q, want idx=0 id=h11", ps.sel, ps.selID)
	}
}

func TestPolicySheetStaleRefreshBlocksMutationsAndCloseRetiresLateReply(t *testing.T) {
	be := policyTestBackend()
	st := be.state["atlas-dev"]
	hs := newHarness(t, be, 100, 24)
	hs.key("enter", "p")

	ps := hs.m.modal.(*policySheet)
	origToken := ps.token
	origConn := ps.conn

	// Stale/failed refresh retains visible state and blocks mutations.
	st.policyErr = errors.New("temporary timeout")
	hs.key("ctrl+r")
	screen := plainScreen(hs.m)
	if !strings.Contains(screen, "Stale view:") || !strings.Contains(screen, "api.example.com:443") {
		t.Fatalf("failed refresh did not keep visible stale state:\n%s", screen)
	}
	beforeCalls := len(be.callList())
	hs.key("enter")
	hs.key("x")
	if len(be.callList()) != beforeCalls {
		t.Fatalf("stale view allowed mutation: %v", be.callList()[beforeCalls:])
	}

	// Recover with ctrl+r once error clears.
	st.policyErr = nil
	hs.key("ctrl+r")
	if ps.staleErr != nil {
		t.Fatalf("ctrl+r did not clear staleErr: %v", ps.staleErr)
	}

	// Close sheet and re-open: a late reply with the old token must NOT overwrite new sheet.
	hs.key("esc")
	hs.key("p")
	ps2 := hs.m.modal.(*policySheet)
	if ps2.token == origToken {
		t.Fatal("reopened sheet reused old token")
	}
	hs.send(policyLoadedMsg{
		token: origToken,
		conn:  origConn,
		snap: api.PolicySnapshot{
			Version:  api.PolicySnapshotVersion,
			Revision: 99,
			Preset:   "evil-stale",
		},
	})
	if ps2.snap != nil && ps2.snap.Preset == "evil-stale" {
		t.Fatal("late reply from closed sheet overwrote new sheet state")
	}

	// Connection change invalidates old sheet replies.
	oldSnapRev := ps2.snap.Revision
	hc := hs.m.hostByName("atlas-dev")
	otherConn := &fakeConn{be: be, name: "atlas-dev", done: make(chan struct{})}
	hc.conn = otherConn
	hs.send(policyLoadedMsg{
		token: ps2.token,
		conn:  ps2.conn,
		snap: api.PolicySnapshot{
			Version:  api.PolicySnapshotVersion,
			Revision: oldSnapRev + 1,
			Preset:   "should-be-dropped",
		},
	})
	if ps2.snap.Preset == "should-be-dropped" || ps2.staleErr == nil {
		t.Fatalf("connection change did not retire queued reply: preset=%q staleErr=%v", ps2.snap.Preset, ps2.staleErr)
	}
}

func TestPolicySheetOlderHelperShowsErrorAndInventsNoList(t *testing.T) {
	be := policyTestBackend()
	be.state["atlas-dev"].policyOldHelper = true
	hs := newHarness(t, be, 100, 24)
	hs.key("enter", "p")

	screen := plainScreen(hs.m)
	if !strings.Contains(screen, "too old for policy commands") {
		t.Fatalf("older helper did not show unsupported error:\n%s", screen)
	}
	if strings.Contains(screen, "Held requests") || strings.Contains(screen, "Rules · net") {
		t.Fatalf("older helper invented a policy list:\n%s", screen)
	}
}

func TestPolicySheetLongDeceptiveSubdomainKeepsBoldRegistrableVisible(t *testing.T) {
	be := policyTestBackend()
	st := be.state["atlas-dev"]
	st.policySnap["s4"] = api.PolicySnapshot{
		Version:      api.PolicySnapshotVersion,
		Revision:     4,
		Session:      "atlas-dev/s4",
		Level:        api.LevelProcess,
		Preset:       api.DefaultSandboxPreset,
		Unknown:      "ask",
		RefusalLimit: api.HoldRefusalLimit,
		Held: []api.HeldRequest{
			{
				ID:          "h9",
				Host:        "api.anthropic.com.padding-label.evil.example",
				Port:        443,
				Waiting:     1,
				OpenedAt:    now.Add(-5 * time.Second),
				ExpiresAt:   now.Add(4*time.Minute + 55*time.Second),
				Registrable: "evil.example",
			},
		},
	}

	for _, dims := range [][2]int{{60, 20}, {80, 24}} {
		hs := newHarness(t, be, dims[0], dims[1])
		hs.key("enter", "p")
		screen := plainScreen(hs.m)
		if !strings.Contains(screen, "evil.example") {
			t.Fatalf("%dx%d: registrable domain evil.example was truncated away:\n%s", dims[0], dims[1], screen)
		}
	}

	// Direct check at very narrow width: prefix truncates from the left while
	// preserving the bold registrable domain.
	rendered := renderBoldRegistrableHost(api.HeldRequest{
		Host: "api.anthropic.com.padding-label.evil.example",
		Port: 443,
	}, 22)
	plain := ansi.Strip(rendered)
	if !strings.Contains(plain, "evil.example:443") {
		t.Fatalf("narrow render = %q, lost evil.example:443", plain)
	}
	if !strings.HasPrefix(plain, "…") {
		t.Fatalf("narrow render = %q, want left-truncated prefix starting with …", plain)
	}
}

func TestPolicySheetFailedAnswerHoldDoesNotMutateConfig(t *testing.T) {
	be := policyTestBackend()
	st := be.state["atlas-dev"]
	st.policyActionErr = errors.New("policy_locked: host is locked")

	hs := newHarness(t, be, 100, 24)
	hs.key("enter", "p")

	beforeCfg := len(be.policyRulesAdded)
	hs.key("r")
	if len(be.policyRulesAdded) != beforeCfg {
		t.Fatalf("r mutated config.toml despite AnswerHold failure: %v", be.policyRulesAdded)
	}
	hs.key("f")
	if len(be.policyRulesAdded) != beforeCfg {
		t.Fatalf("f mutated config.toml despite AnswerHold failure: %v", be.policyRulesAdded)
	}
	sawErrToast := false
	for _, ts := range hs.m.toasts.shown {
		if ts.kind == toastError && strings.Contains(strings.ToLower(ts.text), "policy_locked") {
			sawErrToast = true
			break
		}
	}
	if !sawErrToast {
		t.Fatalf("expected error toast with policy_locked on failed AnswerHold, got toasts=%+v", hs.m.toasts.shown)
	}
}

func TestPolicySheetRawIdentifiersPreservedForLongProfileAndHoldID(t *testing.T) {
	be := policyTestBackend()
	st := be.state["atlas-dev"]
	longProfile := "profile-" + strings.Repeat("a", 70) // 78 runes > 64-rune display cap
	longHoldID := "hold-" + strings.Repeat("b", 70)     // 75 runes > 64-rune display cap
	longRuleID := "rule-" + strings.Repeat("c", 70)     // 75 runes > 64-rune display cap
	snap := st.policySnap["s4"]
	snap.Profile = longProfile
	snap.Held[0].ID = longHoldID
	snap.Rules[0].ID = longRuleID
	snap.Rules[0].Removable = true
	st.policySnap["s4"] = snap

	hs := newHarness(t, be, 100, 24)
	hs.key("enter", "p")

	// Pressing 'f' must target the full untruncated profile name and full raw hold ID.
	hs.key("f")
	if len(be.policyRulesAdded) != 1 || be.policyRulesAdded[0] != "profile:"+longProfile+" allow api.example.com" {
		t.Fatalf("policyRulesAdded = %v, want full untruncated profile %q", be.policyRulesAdded, longProfile)
	}
	foundAnswer := false
	for _, c := range be.callList() {
		if c == "hold.answer atlas-dev s4 "+longHoldID+" session" {
			foundAnswer = true
		}
	}
	if !foundAnswer {
		t.Fatalf("AnswerHold did not receive raw untruncated hold ID %q; calls=%v", longHoldID, be.callList())
	}

	// Move past remaining held row h2 to the removable rule and delete it with its full raw rule ID.
	hs.key("down", "delete")
	foundRm := false
	for _, c := range be.callList() {
		if c == "policy.rm atlas-dev s4 "+longRuleID {
			foundRm = true
		}
	}
	if !foundRm {
		t.Fatalf("PolicyRemove did not receive raw untruncated rule ID %q; calls=%v", longRuleID, be.callList())
	}
}

func TestPolicySheetLocalLockBlocksAnswerHoldAndPushErrStillReloadsSettings(t *testing.T) {
	// 1. A local [lock] in config.toml blocks 'f' before calling AnswerHold.
	store := client.NewStore(client.Roots{ConfigDir: t.TempDir()})
	if err := os.MkdirAll(store.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	cfgTOML := "[lock.network]\ndeny = [\"api.example.com\"]\n\n[profiles.review]\n"
	if err := os.WriteFile(store.SettingsPath(), []byte(cfgTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	be := policyTestBackend()
	// Wrap fakeBackend without policyConfigWriter so runHoldAction uses m.eng (real store).
	type baseOnly struct{ Backend }
	hs := newHarness(t, be, 100, 24)
	hs.m.be = baseOnly{be}
	hs.m.eng = engine.New(engine.Deps{Store: store})
	hs.key("enter", "p")

	beforeCalls := len(be.callList())
	hs.key("f")
	for _, c := range be.callList()[beforeCalls:] {
		if strings.HasPrefix(c, "hold.answer ") {
			t.Fatalf("AnswerHold was called despite local [lock] refusal: %v", be.callList()[beforeCalls:])
		}
	}
	if len(hs.m.toasts.shown) == 0 || hs.m.toasts.shown[len(hs.m.toasts.shown)-1].kind != toastError {
		t.Fatalf("expected error toast for local [lock] refusal, got %+v", hs.m.toasts.shown)
	}

	// 2. When config.toml saved locally (layerSaved=true) and only push failed
	// (err != nil), onPolicyAction still triggers settings reload and session refresh.
	be2 := policyTestBackend()
	hs2 := newHarness(t, be2, 100, 24)
	hs2.key("enter", "p")
	ps := hs2.m.modal.(*policySheet)
	be2.mu.Lock()
	be2.state["atlas-dev"].sessions[0].Name = "refreshed-after-push-err"
	be2.mu.Unlock()
	nextSnap := *ps.rawSnap
	nextSnap.Revision++
	nextSnap.Held = nil
	seqBefore := hs2.m.settingsSeq
	hs2.do(hs2.m.onPolicyAction(policyActionMsg{
		token:      ps.token,
		conn:       ps.conn,
		snap:       nextSnap,
		layerSaved: true,
		err:        &client.UserError{Msg: "push failed on another host", Hint: "Retry policy push.", Code: "push_failed"},
	}))
	if hs2.m.settingsSeq <= seqBefore {
		t.Fatalf("onPolicyAction did not reload settings after partial push failure (seq %d <= %d)", hs2.m.settingsSeq, seqBefore)
	}
	if got := hs2.m.hostByName("atlas-dev").sessions[0].Name; got != "refreshed-after-push-err" {
		t.Fatalf("onPolicyAction did not refresh host sessions after partial push failure: got %q", got)
	}
}

func TestPolicyLogSheetFailedRefreshShowsStaleWarningAndHint(t *testing.T) {
	be := policyTestBackend()
	st := be.state["atlas-dev"]
	st.policyLog = map[string][]api.PolicyLogEntry{
		"s4": {{
			Time:    now.Add(-5 * time.Second).UTC().Format(time.RFC3339),
			Door:    api.DefaultPolicyDoor,
			Event:   "allow",
			Session: "s4",
			Detail:  "api.stripe.com",
		}},
	}
	hs := newHarness(t, be, 100, 24)
	hs.key("enter")
	hs.do(hs.m.openPolicyLogSheet())
	pl := hs.m.modal.(*policyLogSheet)

	// Failed Ctrl+R refresh with existing entries marks view stale with recovery hint.
	hs.do(hs.m.onPolicyLogLoaded(policyLogLoadedMsg{
		token: pl.token,
		conn:  pl.conn,
		err: &client.UserError{
			Msg:  "log refresh timed out",
			Hint: "Press Ctrl+R to retry.",
			Code: "timeout",
		},
	}))
	if pl.staleErr == nil || pl.err != nil {
		t.Fatalf("after failed refresh with entries: staleErr=%v err=%v, want staleErr set and err nil", pl.staleErr, pl.err)
	}
	screen := plainScreen(hs.m)
	if !strings.Contains(screen, "Stale view: log refresh timed out") || !strings.Contains(screen, "Press Ctrl+R to retry.") || !strings.Contains(screen, "api.stripe.com") {
		t.Fatalf("failed refresh did not show stale warning, hint and prior entries:\n%s", screen)
	}

	// Connection change with zero loaded entries sets pl.err (not staleErr alongside empty state).
	pl.entries = nil
	pl.staleErr = nil
	hs.do(hs.m.onPolicyLogLoaded(policyLogLoadedMsg{
		token: pl.token,
		conn:  &fakeConn{be: be, name: "atlas-dev", done: make(chan struct{})},
	}))
	if pl.err == nil || pl.staleErr != nil {
		t.Fatalf("connection change with no entries: err=%v staleErr=%v, want err set and staleErr nil", pl.err, pl.staleErr)
	}
}
