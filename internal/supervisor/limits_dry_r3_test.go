package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
)

func TestPlainSandboxKillPropagatesErrorAndBoundsReapWait(t *testing.T) {
	p := &plainSandbox{
		id:       "pln12345",
		started:  true,
		done:     make(chan struct{}),
		killWait: 40 * time.Millisecond,
		killGroupFn: func(int) error {
			return syscall.EPERM
		},
	}
	p.proc.SetPID(99999)

	start := time.Now()
	err := p.Stop(context.Background(), 20*time.Millisecond)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("plainSandbox.Stop returned nil on EPERM + unreaped done")
	}
	if !errors.Is(err, syscall.EPERM) || !strings.Contains(err.Error(), "did not exit within") {
		t.Fatalf("plainSandbox.Stop err = %v, want EPERM + timeout", err)
	}
	if elapsed > 400*time.Millisecond {
		t.Fatalf("plainSandbox.Stop blocked for %v, want bounded reap wait", elapsed)
	}

	// Already-started error hint follows style rules (capitalised + full stop).
	if _, serr := p.Start(context.Background()); serr == nil || !strings.Contains(serr.Error(), "Try: Stop the session first.") {
		t.Fatalf("plainSandbox double Start err = %v, want capitalised Try: sentence", serr)
	}

	// ESRCH with prompt reap returns nil.
	p2 := &plainSandbox{
		id:       "pln22345",
		started:  true,
		done:     make(chan struct{}),
		killWait: 200 * time.Millisecond,
		killGroupFn: func(int) error {
			return syscall.ESRCH
		},
	}
	p2.proc.SetPID(88888)
	go func() {
		time.Sleep(10 * time.Millisecond)
		close(p2.done)
	}()
	if err := p2.Kill(); err != nil {
		t.Fatalf("plainSandbox.Kill on ESRCH + reap = %v, want nil", err)
	}
}

func TestUsageByModelIsBoundedInSupervisorAndEgressAndBudgetSaveMarksDirty(t *testing.T) {
	sb := &wedgedStopSandbox{done: make(chan struct{})}
	close(sb.done)
	const id = "usg12345"
	sup := newMinimalStopSupervisor(t, id, sb)
	tracker := egress.NewUsageTracker()

	const nEvents = api.MaxUsageModels + 40
	var wantTokens int64
	for i := range nEvents {
		longModel := fmt.Sprintf("provider-model-%03d-%s", i, strings.Repeat("x", 220))
		rec := api.TokenUsage{Model: longModel, InputTokens: 10, OutputTokens: 5, TotalTokens: 15}
		wantTokens += 15
		tracker.Add(rec)
		sup.handleEgressUsageAndBudget(egress.AuditEvent{Usage: &rec})
	}

	snap := tracker.Snapshot()
	if snap.Total.TotalTokens != wantTokens {
		t.Fatalf("tracker total = %d, want %d", snap.Total.TotalTokens, wantTokens)
	}
	if len(snap.ByModel) > api.MaxUsageModels {
		t.Fatalf("tracker ByModel len = %d, exceeds cap %d", len(snap.ByModel), api.MaxUsageModels)
	}
	if _, hasOther := snap.ByModel[api.UsageModelOther]; !hasOther {
		t.Fatalf("tracker ByModel missing overflow bucket %q", api.UsageModelOther)
	}
	for k := range snap.ByModel {
		if len(k) > api.MaxUsageModelKeyLen {
			t.Fatalf("tracker model key len %d exceeds cap %d", len(k), api.MaxUsageModelKeyLen)
		}
	}

	sup.mu.Lock()
	supUsage := sup.m.Usage.Clone()
	sup.mu.Unlock()
	if supUsage == nil || supUsage.Total.TotalTokens != wantTokens {
		t.Fatalf("supervisor usage total = %+v, want %d", supUsage, wantTokens)
	}
	if len(supUsage.ByModel) > api.MaxUsageModels {
		t.Fatalf("supervisor ByModel len = %d, exceeds cap %d", len(supUsage.ByModel), api.MaxUsageModels)
	}
	if _, hasOther := supUsage.ByModel[api.UsageModelOther]; !hasOther {
		t.Fatalf("supervisor ByModel missing overflow bucket %q", api.UsageModelOther)
	}

	// Budget-only model_budget event (ev.Usage == nil) must persist Budget to manifest.json.
	sup.handleEgressUsageAndBudget(egress.AuditEvent{Rule: "model_budget", BudgetLimit: 7777, BudgetUsed: 7777})
	reloaded, err := host.LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Usage == nil || reloaded.Usage.Budget != 7777 {
		t.Fatalf("reloaded budget = %+v, want 7777", reloaded.Usage)
	}

	// Blocked manifest saves must mark primary and child dirty for tickLoop retry.
	const childID = "usg22345"
	childM := &host.Manifest{Schema: 1, ID: childID, SandboxOf: id, Name: "child", Agent: host.AgentInfo{Kind: "shell"}}
	if err := childM.Save(); err != nil {
		t.Fatal(err)
	}
	childSess := &sandboxSession{id: childID, m: childM}
	sup.sessions[childID] = childSess

	for _, target := range []string{id, childID} {
		mp := paths.Manifest(target)
		if err := os.Remove(mp); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(mp, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(mp) })
	}

	sup.handleEgressUsageAndBudget(egress.AuditEvent{Rule: "model_budget", BudgetLimit: 9999, BudgetUsed: 9999})
	sup.adjustSSHConnections(childID, +1)
	sup.mu.Lock()
	pDirty := sup.dirty
	cDirty := childSess.dirty
	sup.mu.Unlock()
	if !pDirty || !cDirty {
		t.Fatalf("failed saves did not mark dirty: primary=%v child=%v", pDirty, cDirty)
	}
}

type deadlineInterruptibleWriter struct {
	entered chan struct{}
	unblock chan struct{}
	once    sync.Once
	exited  atomic.Bool
}

func (w *deadlineInterruptibleWriter) Write(p []byte) (int, error) {
	select {
	case w.entered <- struct{}{}:
	default:
	}
	<-w.unblock
	// Brief work after wake so returning before join would observe exited == false.
	time.Sleep(15 * time.Millisecond)
	w.exited.Store(true)
	return 0, os.ErrDeadlineExceeded
}

func (w *deadlineInterruptibleWriter) SetWriteDeadline(t time.Time) error {
	if !t.IsZero() && !t.After(time.Now()) {
		w.once.Do(func() { close(w.unblock) })
	}
	return nil
}

func TestStdioNetConnCloseJoinsWritePumpWithoutCancelCallback(t *testing.T) {
	pr, pw := io.Pipe()
	t.Cleanup(func() {
		_ = pw.Close()
		_ = pr.Close()
	})
	dw := &deadlineInterruptibleWriter{
		entered: make(chan struct{}, 1),
		unblock: make(chan struct{}),
	}
	conn := newStdioNetConn(bufio.NewReader(pr), dw)
	go func() {
		_, _ = conn.Write([]byte("payload"))
	}()
	select {
	case <-dw.entered:
	case <-time.After(time.Second):
		t.Fatal("writer pump did not enter Write")
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !dw.exited.Load() {
		t.Fatal("stdioNetConn.Close returned before writePump exited when cancelWrite == nil")
	}
}

func TestAllowCtlEventFrameChecksTargetSessionDirectlyAndEnforcesBudget(t *testing.T) {
	sup := &Supervisor{
		id:      "evt12345",
		limiter: newEventLimiter(1),
		log:     slog.New(slog.DiscardHandler),
		sessions: map[string]*sandboxSession{
			"evt12345": {id: "evt12345", setupPending: false},
			"chd12345": {id: "chd12345", setupPending: true},
			"chd22345": {id: "chd22345", setupPending: false},
		},
	}
	now := time.Now()
	// Exhaust ordinary limiter token so only setup-exempt frames pass.
	if !sup.limiter.Allow(now) {
		t.Fatal("expected initial limiter token")
	}
	frameFor := func(sessID string) []byte {
		b, _ := json.Marshal(map[string]string{"type": "setup_output", "session": sessID})
		return b
	}
	if sup.allowCtlEventFrame(frameFor("chd22345"), now) {
		t.Fatal("setup_output for non-pending child should not bypass limiter")
	}
	if sup.allowCtlEventFrame(frameFor(""), now) {
		t.Fatal("setup_output for non-pending primary should not bypass limiter")
	}
	for i := range maxSupervisorSetupOutputEvents {
		if !sup.allowCtlEventFrame(frameFor("chd12345"), now) {
			t.Fatalf("setup_output #%d for pending child unexpectedly denied", i)
		}
	}
	if sup.allowCtlEventFrame(frameFor("chd12345"), now) {
		t.Fatal("setup_output past maxSupervisorSetupOutputEvents should be denied")
	}
}

func TestPreparePulledAdditionsMatchesHostPlanPulledAdditionsAndPortHintFormat(t *testing.T) {
	sb := &wedgedStopSandbox{done: make(chan struct{})}
	close(sb.done)
	const id = "pld12345"
	sup := newMinimalStopSupervisor(t, id, sb)

	existing := make([]string, host.MaxPulledCommits)
	for i := range existing {
		existing[i] = fmt.Sprintf("%040x", i+1)
	}
	sup.m.Pulled = existing
	extra := []string{fmt.Sprintf("%040x", host.MaxPulledCommits+1)}

	if _, perr := sup.preparePulledAdditions(id, extra); perr == nil || perr.Code != "pulled_limit" {
		t.Fatalf("preparePulledAdditions at MaxPulledCommits = %+v, want pulled_limit", perr)
	}
	if _, err := host.PlanPulledAdditions(sup.m, extra); err == nil || !strings.Contains(err.Error(), "manifest limit") {
		t.Fatalf("host.PlanPulledAdditions at MaxPulledCommits = %v, want pulled_limit", err)
	}

	// Verify port_not_granted hint uses ", or " per style rules.
	_, perr := sup.preparePortStreamOpen(id, nil, json.RawMessage(`{"port":8080}`))
	if perr == nil || perr.Code != "port_not_granted" {
		t.Fatalf("preparePortStreamOpen = %+v, want port_not_granted", perr)
	}
	wantHint := fmt.Sprintf("%s policy allow port 8080, or %s forward", brand.Name, brand.Name)
	if perr.Hint != wantHint {
		t.Fatalf("port_not_granted Hint = %q, want %q", perr.Hint, wantHint)
	}
}
