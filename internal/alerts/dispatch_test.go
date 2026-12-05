package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

// fakeClock moves only when a test says so. Its timers run in the goroutine
// that calls Advance.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

type fakeTimer struct {
	at      time.Time
	f       func()
	stopped bool
	fired   bool
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 10, 15, 10, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) AfterFunc(d time.Duration, f func()) func() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{at: c.now.Add(d), f: f}
	c.timers = append(c.timers, t)
	return func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		was := !t.stopped && !t.fired
		t.stopped = true
		return was
	}
}

// Advance moves the clock on and runs the timers that came due.
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	var due []func()
	for _, t := range c.timers {
		if !t.stopped && !t.fired && !t.at.After(c.now) {
			t.fired = true
			due = append(due, t.f)
		}
	}
	c.mu.Unlock()
	for _, f := range due {
		f()
	}
}

// waitTimer waits until one timer is waiting.
func (c *fakeClock) waitTimer(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		k := 0
		for _, x := range c.timers {
			if !x.stopped && !x.fired {
				k++
			}
		}
		c.mu.Unlock()
		if k == 1 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("no waiting timer")
}

// rig is a dispatcher with a fake clock, writing to a test server.
type rig struct {
	t     *testing.T
	d     *Dispatcher
	clock *fakeClock
	path  string
	log   *DeliveryLog
	got   chan Event
}

func newRig(t *testing.T, cfg string, limiter Limiter) *rig {
	t.Helper()
	r := &rig{t: t, clock: newFakeClock(), got: make(chan Event, 64)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var ev Event
		b, _ := io.ReadAll(req.Body)
		if json.Unmarshal(b, &ev) == nil {
			r.got <- ev
		}
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	r.path = filepath.Join(dir, "alerts.toml")
	r.write(strings.ReplaceAll(cfg, "URL", srv.URL))
	r.log = &DeliveryLog{Path: filepath.Join(dir, "alerts.log"), Lock: filepath.Join(dir, "alerts.rate")}
	if limiter == nil {
		limiter = &FileLimiter{Path: filepath.Join(dir, "alerts.rate"), Max: 1000, Window: time.Minute}
	}
	r.d = New(Options{Path: r.path, Host: "box", Clock: r.clock, Limiter: limiter, Log: r.log, RetryWait: time.Millisecond})
	t.Cleanup(func() { r.d.Close(time.Second) })
	return r
}

func (r *rig) write(cfg string) {
	r.t.Helper()
	if err := os.WriteFile(r.path, []byte(cfg), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) event(kind string) Event {
	return Event{Event: kind, Session: Session{ID: "abc123", Name: "auth-fix", Agent: "claude", Dir: "/src"}, Detail: "Do you want to proceed?"}
}

// expect waits for one delivered event of kind.
func (r *rig) expect(kind string) Event {
	r.t.Helper()
	select {
	case ev := <-r.got:
		if ev.Event != kind {
			r.t.Fatalf("got %s, want %s", ev.Event, kind)
		}
		return ev
	case <-time.After(5 * time.Second):
		r.t.Fatalf("no %s was delivered", kind)
	}
	return Event{}
}

// none checks that nothing was delivered.
func (r *rig) none() {
	r.t.Helper()
	select {
	case ev := <-r.got:
		r.t.Fatalf("%s was delivered", ev.Event)
	case <-time.After(100 * time.Millisecond):
	}
}

// skipped waits for a log line that says why an event was not sent.
func (r *rig) skipped(why string) {
	r.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		entries, _ := r.log.Tail(100)
		for _, e := range entries {
			if strings.Contains(e.Skipped, why) {
				return
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	r.t.Fatalf("no log line says %q", why)
}

const hookCfg = "events = [\"needs_input\", \"failed\", \"turn_done\", \"oom\", \"exited\"]\n[[destination]]\ntype = \"webhook\"\nurl = \"URL\"\n"

func TestDelayThenSend(t *testing.T) {
	r := newRig(t, hookCfg, nil)
	r.d.Notify(r.event(NeedsInput))
	r.clock.waitTimer(t)
	r.clock.Advance(9 * time.Second)
	r.none()
	r.clock.Advance(time.Second)
	ev := r.expect(NeedsInput)
	if ev.V != 1 || ev.Host != "box" || ev.Summary != "auth-fix on box needs you" || ev.Time != "2026-10-15T10:00:00Z" {
		t.Errorf("event = %+v", ev)
	}
	if ev.Detail != "" {
		t.Error("detail was sent with detail off")
	}
	entries := r.logged(1)
	if len(entries) != 1 || !entries[0].OK || entries[0].Type != "webhook" || entries[0].Session != "auth-fix" {
		t.Errorf("log = %+v", entries)
	}
}

func TestDelayDroppedWhenStateChanges(t *testing.T) {
	r := newRig(t, hookCfg, nil)
	r.d.Notify(r.event(NeedsInput))
	r.clock.waitTimer(t)
	r.d.StateChanged()
	r.clock.Advance(10 * time.Second)
	r.skipped("moved on")
	r.none()
}

// The holder reads when a person last typed, for its memory warning.
func TestTypedAt(t *testing.T) {
	r := newRig(t, hookCfg, nil)
	if at := r.d.TypedAt(); !at.IsZero() {
		t.Fatalf("TypedAt before any typing = %v", at)
	}
	r.clock.Advance(time.Second)
	r.d.Typed()
	if at, want := r.d.TypedAt(), r.clock.Now(); !at.Equal(want) {
		t.Errorf("TypedAt = %v, want %v", at, want)
	}
}

func TestDelayDroppedWhenTyping(t *testing.T) {
	r := newRig(t, hookCfg, nil)
	r.d.Typed() // typing before the question does not count
	r.clock.Advance(time.Second)
	r.d.Notify(r.event(NeedsInput))
	r.clock.waitTimer(t)
	r.clock.Advance(3 * time.Second)
	r.d.Typed()
	r.clock.Advance(7 * time.Second)
	r.skipped("typed")
	r.none()

	// With quiet_when_typing off, typing does not stop it.
	r.write("quiet_when_typing = false\ndetail = true\n" + strings.SplitN(r.read(), "\n", 2)[1])
	r.clock.Advance(time.Minute)
	r.d.Notify(r.event(NeedsInput))
	r.clock.waitTimer(t)
	r.d.Typed()
	r.clock.Advance(10 * time.Second)
	if ev := r.expect(NeedsInput); ev.Detail != "Do you want to proceed?" {
		t.Errorf("detail = %q with detail on", ev.Detail)
	}
}

// logged waits until the log has at least n entries, and returns them.
func (r *rig) logged(n int) []api.AlertLogEntry {
	r.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		entries, _ := r.log.Tail(100)
		if len(entries) >= n {
			return entries
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("the log has %d entries, want %d", len(entries), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (r *rig) read() string {
	b, _ := os.ReadFile(r.path)
	return string(b)
}

// end is a session's end, as the holder raises it: with the program's exit
// code, and the signal that stopped it, if any.
func (r *rig) end(kind string, code int, signal string) Event {
	ev := r.event(kind)
	ev.ExitCode, ev.Signal = &code, signal
	return ev
}

// notHeld checks that the per-session limit held nothing back.
func (r *rig) notHeld() {
	r.t.Helper()
	entries, _ := r.log.Tail(100)
	for _, e := range entries {
		if strings.Contains(e.Skipped, "this session sent one") {
			r.t.Errorf("the log says %q", e.Skipped)
		}
	}
}

// A session sends one event of a kind a minute. The oom of a process that
// the program started is not the session's end, so a second one waits.
func TestPerSessionLimit(t *testing.T) {
	r := newRig(t, hookCfg, nil)
	r.d.Notify(r.event(OOM))
	r.expect(OOM)
	r.clock.Advance(30 * time.Second)
	r.d.Notify(r.event(OOM))
	r.skipped("this session sent one oom in the last minute")
	long := r.event(TurnDone)
	long.Turn = 2 * time.Minute
	r.d.Notify(long) // another kind is not limited
	r.expect(TurnDone)
	r.clock.Advance(31 * time.Second)
	r.d.Notify(r.event(OOM))
	r.expect(OOM)
}

// The cap stops a process that the program started, then the program
// itself within the minute. The second oom is the session's end, which the
// per-session limit never holds back (decision 0026).
func TestEndNotHeldBack(t *testing.T) {
	r := newRig(t, hookCfg, nil)
	r.d.Notify(r.event(OOM))
	if ev := r.expect(OOM); ev.ExitCode != nil {
		t.Errorf("a child's oom has exit code %d", *ev.ExitCode)
	}
	r.clock.Advance(10 * time.Second)
	r.d.Notify(r.end(OOM, 137, "killed"))
	if ev := r.expect(OOM); ev.ExitCode == nil || *ev.ExitCode != 137 || ev.Signal != "killed" {
		t.Errorf("the program's oom = %+v", ev)
	}
	r.notHeld()
}

// Each run of a session ends once, but two runs can end within a minute.
// Today a restore or a resume starts a new holder, whose dispatcher has no
// minute yet. Both ends go out under one dispatcher too, also with code 0.
func TestEndsOfTwoRuns(t *testing.T) {
	r := newRig(t, hookCfg, nil)
	r.d.Notify(r.end(Failed, 1, ""))
	r.expect(Failed)
	r.clock.Advance(20 * time.Second)
	r.d.Notify(r.end(Failed, 2, ""))
	if ev := r.expect(Failed); ev.ExitCode == nil || *ev.ExitCode != 2 {
		t.Errorf("the second run's end = %+v", ev)
	}
	r.d.Notify(r.end(Exited, 0, ""))
	r.expect(Exited)
	r.clock.Advance(20 * time.Second)
	r.d.Notify(r.end(Exited, 0, ""))
	r.expect(Exited)
	r.notHeld()
}

// An end does not start the minute: a child's oom in a later run still goes
// out within a minute of the last run's oom. That child's oom starts the
// minute, so a second one within it is dropped.
func TestEndStartsNoMinute(t *testing.T) {
	r := newRig(t, hookCfg, nil)
	r.d.Notify(r.end(OOM, 137, "killed"))
	r.expect(OOM)
	r.clock.Advance(10 * time.Second)
	r.d.Notify(r.event(OOM))
	if ev := r.expect(OOM); ev.ExitCode != nil {
		t.Errorf("a child's oom = %+v", ev)
	}
	r.notHeld()
	r.clock.Advance(10 * time.Second)
	r.d.Notify(r.event(OOM))
	r.skipped("this session sent one oom in the last minute")
	r.none()
}

// The host's limit counts a session's end like any other event.
func TestHostLimitHoldsForEnds(t *testing.T) {
	lim := &FileLimiter{Path: filepath.Join(t.TempDir(), "rate"), Max: 1, Window: time.Minute}
	r := newRig(t, hookCfg, lim)
	r.d.Notify(r.event(OOM))
	r.expect(OOM)
	r.d.Notify(r.end(OOM, 137, "killed"))
	r.skipped("the host sent")
	r.none()
	r.notHeld()
}

// The memory warning goes out at once, also while a person types, and its
// limit is its own: a needs_input in the same minute still goes out.
func TestMemoryNotHeldBack(t *testing.T) {
	r := newRig(t, "events = [\"needs_input\", \"memory\"]\ndelay = \"0s\"\n[[destination]]\ntype = \"webhook\"\nurl = \"URL\"\n", nil)
	r.d.Typed()
	ev := r.event(Memory)
	ev.Usage = "2.7 of 2.9 GiB"
	r.d.Notify(ev)
	if got := r.expect(Memory); got.Summary != "auth-fix on box is close to its memory cap (2.7 of 2.9 GiB)" {
		t.Errorf("summary = %q", got.Summary)
	}
	r.d.Notify(r.event(NeedsInput))
	r.expect(NeedsInput)
	r.clock.Advance(30 * time.Second)
	r.d.Notify(r.event(Memory))
	r.skipped("one memory in the last minute")
	r.none()
}

func TestHostLimit(t *testing.T) {
	dir := t.TempDir()
	lim := &FileLimiter{Path: filepath.Join(dir, "rate"), Max: 2, Window: time.Minute}
	r := newRig(t, hookCfg, lim)
	for _, k := range []string{Failed, OOM, Exited} {
		r.d.Notify(r.event(k))
	}
	r.expect(Failed)
	r.expect(OOM)
	r.skipped("the host sent")
	r.none()
}

// refuseFirst is a host at its limit for the first event only.
type refuseFirst struct {
	mu   sync.Mutex
	seen bool
}

func (l *refuseFirst) Allow(time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	was := l.seen
	l.seen = true
	return was
}

// An event that the host's limit drops was not sent, so it starts no
// minute for the session: the next event of its kind goes out.
func TestHostLimitStartsNoMinute(t *testing.T) {
	r := newRig(t, hookCfg, &refuseFirst{})
	r.d.Notify(r.event(Failed))
	r.skipped("the host sent")
	r.clock.Advance(10 * time.Second)
	r.d.Notify(r.event(Failed))
	r.expect(Failed)
	entries, _ := r.log.Tail(100)
	for _, e := range entries {
		if strings.Contains(e.Skipped, "this session sent one") {
			t.Errorf("the log says %q, but no failed went out before", e.Skipped)
		}
	}
}

func TestEventsAndMinTurn(t *testing.T) {
	r := newRig(t, "events = [\"turn_done\"]\nmin_turn = \"60s\"\n[[destination]]\ntype = \"webhook\"\nurl = \"URL\"\n", nil)
	r.d.Notify(r.event(Failed)) // not in events
	short := r.event(TurnDone)
	short.Turn = 59 * time.Second
	r.d.Notify(short)
	long := r.event(TurnDone)
	long.Turn = 61 * time.Second
	r.d.Notify(long)
	// Events are handled in order, so the long turn arriving first means the
	// others were dropped.
	if ev := r.expect(TurnDone); ev.Summary != "auth-fix on box finished a turn (1m1s)" {
		t.Errorf("summary = %q", ev.Summary)
	}
	r.none()
}

func TestReloadAndOff(t *testing.T) {
	r := newRig(t, hookCfg, nil)
	r.d.Notify(r.event(Failed))
	r.expect(Failed)
	r.logged(1)

	// A change takes effect at the next event; a broken file turns alerts off
	// and says why in the log.
	r.write("events = [\"nope\"]\n")
	r.d.Notify(r.event(OOM))
	deadline := time.Now().Add(5 * time.Second)
	for {
		entries, _ := r.log.Tail(10)
		if e := entries[len(entries)-1]; e.Event == "config" && strings.Contains(e.Error, "unknown event") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the broken file was not logged")
		}
		time.Sleep(5 * time.Millisecond)
	}
	r.none()

	if err := os.Remove(r.path); err != nil {
		t.Fatal(err)
	}
	r.d.Notify(r.event(Exited))
	r.none()
}

func TestCloseMutes(t *testing.T) {
	r := newRig(t, hookCfg, nil)
	r.d.Notify(r.event(NeedsInput))
	r.clock.waitTimer(t)
	r.d.Close(time.Second)
	r.clock.Advance(time.Minute)
	r.d.Notify(r.event(Failed))
	r.none()
}

func TestSendNow(t *testing.T) {
	r := newRig(t, "events = [\"failed\"]\n[[destination]]\ntype = \"webhook\"\nurl = \"URL\"\nevents = [\"oom\"]\n[[destination]]\ntype = \"webhook\"\nurl = \"https://127.0.0.1:1/secret-path\"\n", nil)
	ev, err := TestEvent(NeedsInput, "/home/u")
	if err != nil {
		t.Fatal(err)
	}
	res, err := SendNow(context.Background(), Options{Path: r.path, Host: "box", Log: r.log, RetryWait: time.Millisecond}, ev)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 2 || !res[0].OK || res[1].OK || res[1].Target != "https://127.0.0.1:1/…" {
		t.Errorf("results = %+v", res)
	}
	got := r.expect(NeedsInput)
	if got.Summary != "Test: alerts-test on box needs you" {
		t.Errorf("summary = %q", got.Summary)
	}
	raw, _ := os.ReadFile(r.log.Path)
	if strings.Contains(string(raw), "secret-path") {
		t.Errorf("the log shows a secret: %s", raw)
	}

	if _, err := SendNow(context.Background(), Options{Path: filepath.Join(t.TempDir(), "none.toml"), Log: r.log}, ev); err == nil || !strings.Contains(err.Error(), "off") {
		t.Errorf("SendNow with no file = %v", err)
	}
	if _, err := TestEvent("nope", ""); err == nil {
		t.Error("TestEvent took an unknown kind")
	}
}

func TestLogRecordsResults(t *testing.T) {
	r := newRig(t, hookCfg, nil)
	r.d.Notify(r.event(Failed))
	r.expect(Failed)
	entries := r.logged(1)
	if len(entries) != 1 || entries[0].Event != Failed || entries[0].ID != "abc123" || !strings.HasPrefix(entries[0].Target, "http://127.0.0.1:") {
		t.Errorf("log = %+v", entries)
	}
}

func TestSecretMisuseSkipsRateLimitAndFormatsSummary(t *testing.T) {
	cfg := "events = [\"secret_misuse\"]\n[[destination]]\ntype = \"webhook\"\nurl = \"URL\"\n"
	r := newRig(t, cfg, nil)
	ev1 := r.event(SecretMisuse)
	ev1.Reason = "decoy aws, sent to sts.amazonaws.com"
	ev2 := r.event(SecretMisuse)
	ev2.Reason = "decoy git, sent to github.com"

	// Two immediate secret_misuse alerts within the same minute must both fire
	// (isolation spec 10.8: secret_misuse skips the once-a-minute limit).
	r.d.Notify(ev1)
	got1 := r.expect(SecretMisuse)
	if !strings.Contains(got1.Summary, "secret misuse") || !strings.Contains(got1.Summary, "decoy aws, sent to sts.amazonaws.com") {
		t.Fatalf("summary1 = %q", got1.Summary)
	}
	r.d.Notify(ev2)
	got2 := r.expect(SecretMisuse)
	if !strings.Contains(got2.Summary, "decoy git, sent to github.com") {
		t.Fatalf("summary2 = %q", got2.Summary)
	}
	if _, err := TestEvent(SecretMisuse, ""); err != nil {
		t.Fatalf("TestEvent(SecretMisuse): %v", err)
	}
}

type countingLimiter struct {
	mu    sync.Mutex
	calls int
	delay time.Duration
	allow bool
}

func (l *countingLimiter) Allow(time.Time) bool {
	if l.delay > 0 {
		time.Sleep(l.delay)
	}
	l.mu.Lock()
	l.calls++
	allow := l.allow
	l.mu.Unlock()
	return allow
}

func (l *countingLimiter) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.calls
}

func TestFullWorkQueueDoesNotConsumeHostQuota(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-req.Context().Done():
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "alerts.toml")
	cfg := strings.ReplaceAll(hookCfg, "URL", srv.URL)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	log := &DeliveryLog{Path: filepath.Join(dir, "alerts.log"), Lock: filepath.Join(dir, "alerts.rate")}
	lim := &countingLimiter{allow: true}
	d := New(Options{Path: cfgPath, Host: "box", Clock: newFakeClock(), Limiter: lim, Log: log, RetryWait: time.Millisecond})
	defer func() {
		close(release)
		d.Close(time.Second)
	}()

	endCode := 1
	mkEnd := func() Event {
		return Event{Event: Failed, ExitCode: &endCode, Session: Session{ID: "abc123", Name: "s"}}
	}

	// First event blocks worker in deliverAll.
	d.Notify(mkEnd())
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("worker never started first delivery")
	}

	// Overflow d.work (cap 16) with 25 more end events so at least 9 drop in queue().
	for range workQueue + 9 {
		d.Notify(mkEnd())
	}
	deadline := time.Now().Add(5 * time.Second)
	dropped := 0
	for time.Now().Before(deadline) {
		entries, _ := log.Tail(100)
		dropped = 0
		for _, e := range entries {
			if strings.Contains(e.Skipped, "too many alerts are waiting") {
				dropped++
			}
		}
		if dropped >= 9 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if dropped < 9 {
		t.Fatalf("dropped = %d, want at least 9", dropped)
	}
	// Limiter.Allow must have been called only once (for the active delivery),
	// never for the 9+ events dropped on the full queue.
	if got := lim.count(); got != 1 {
		t.Fatalf("Limiter.Allow calls while queue full = %d, want 1", got)
	}
}

type slowDrainClock struct {
	fakeClock
	sleepOnNow time.Duration
	armed      sync.Mutex
	on         bool
}

func (c *slowDrainClock) Now() time.Time {
	c.armed.Lock()
	slow := c.on
	c.armed.Unlock()
	if slow {
		time.Sleep(c.sleepOnNow)
	}
	return c.fakeClock.Now()
}

func TestCloseHonoursWaitBudgetDuringDrainAndSlowLimiter(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "alerts.toml")
	cfg := strings.ReplaceAll(hookCfg, "URL", srv.URL)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	log := &DeliveryLog{Path: filepath.Join(dir, "alerts.log"), Lock: filepath.Join(dir, "alerts.rate")}
	clk := &slowDrainClock{
		fakeClock:  *newFakeClock(),
		sleepOnNow: 60 * time.Millisecond,
	}
	lim := &countingLimiter{allow: true, delay: 250 * time.Millisecond}
	d := New(Options{Path: cfgPath, Host: "box", Clock: clk, Limiter: lim, Log: log, RetryWait: time.Millisecond})

	endCode := 1
	// Queue 6 events before enabling slow drain so loop() has a backlog to drain.
	for range 6 {
		d.Notify(Event{Event: Failed, ExitCode: &endCode, Session: Session{ID: "abc123", Name: "s"}})
	}
	clk.armed.Lock()
	clk.on = true
	clk.armed.Unlock()

	start := time.Now()
	d.Close(40 * time.Millisecond)
	elapsed := time.Since(start)
	if elapsed > 200*time.Millisecond {
		t.Fatalf("Close(40ms) took %s, exceeded wait budget", elapsed)
	}
}

type recordingLimiter struct {
	mu    sync.Mutex
	times []time.Time
	inner Limiter
}

func (l *recordingLimiter) Allow(now time.Time) bool {
	l.mu.Lock()
	l.times = append(l.times, now)
	l.mu.Unlock()
	return l.inner.Allow(now)
}

func (l *recordingLimiter) recorded() []time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]time.Time, len(l.times))
	copy(out, l.times)
	return out
}

// A slow delivery must not let a queued event carry a stale enqueue timestamp
// into the per-session gap or host-wide FileLimiter.
func TestRateLimitsEvaluatedAtDeliveryTimeAfterSlowDelivery(t *testing.T) {
	firstStarted := make(chan struct{}, 1)
	releaseFirst := make(chan struct{})
	delivered := make(chan Event, 8)
	var firstOnce sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var ev Event
		b, _ := io.ReadAll(req.Body)
		_ = json.Unmarshal(b, &ev)
		firstOnce.Do(func() {
			firstStarted <- struct{}{}
			select {
			case <-releaseFirst:
			case <-req.Context().Done():
			}
		})
		delivered <- ev
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "alerts.toml")
	cfg := strings.ReplaceAll(hookCfg, "URL", srv.URL)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	log := &DeliveryLog{Path: filepath.Join(dir, "alerts.log"), Lock: filepath.Join(dir, "alerts.rate")}
	clk := newFakeClock()
	baseTime := clk.Now()
	lim := &recordingLimiter{
		inner: &FileLimiter{Path: filepath.Join(dir, "alerts.rate"), Max: 2, Window: time.Minute},
	}
	d := New(Options{Path: cfgPath, Host: "box", Clock: clk, Limiter: lim, Log: log, RetryWait: time.Millisecond})
	defer func() {
		select {
		case <-releaseFirst:
		default:
			close(releaseFirst)
		}
		d.Close(time.Second)
	}()

	// Event 1 blocks worker at t=0.
	d.Notify(Event{Event: Failed, Session: Session{ID: "abc123", Name: "s"}})
	select {
	case <-firstStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("worker never started first delivery")
	}

	// OOM #1 is queued at t=0 while worker is blocked.
	d.Notify(Event{Event: OOM, Session: Session{ID: "abc123", Name: "s"}})
	// Wait briefly so loop() moves OOM #1 into d.work before advancing the clock.
	deadline := time.Now().Add(2 * time.Second)
	for len(d.in) > 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}

	// Simulate a 65-second slow delivery, then release the first delivery.
	clk.Advance(65 * time.Second)
	close(releaseFirst)

	// Receive Failed, then OOM #1 (delivered at t=65s).
	for _, want := range []string{Failed, OOM} {
		select {
		case ev := <-delivered:
			if ev.Event != want {
				t.Fatalf("delivered %s, want %s", ev.Event, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for %s", want)
		}
	}

	// OOM #2 at t=65s must be suppressed by the 1/min per-session gap because
	// OOM #1 was actually delivered at t=65s (not t=0s).
	d.Notify(Event{Event: OOM, Session: Session{ID: "abc123", Name: "s"}})
	deadline = time.Now().Add(5 * time.Second)
	for {
		entries, _ := log.Tail(100)
		found := false
		for _, e := range entries {
			if strings.Contains(e.Skipped, "this session sent one oom in the last minute") {
				found = true
				break
			}
		}
		if found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("OOM #2 was not suppressed by per-session rate limit after delayed OOM #1")
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case ev := <-delivered:
		t.Fatalf("unexpected delivery after per-session suppression: %+v", ev)
	case <-time.After(100 * time.Millisecond):
	}

	// Confirm the host limiter recorded OOM #1 at delivery time (t+65s), not enqueue time (t+0s).
	gotTimes := lim.recorded()
	if len(gotTimes) != 2 {
		t.Fatalf("Limiter.Allow calls = %d (%v), want 2", len(gotTimes), gotTimes)
	}
	if !gotTimes[0].Equal(baseTime) || !gotTimes[1].Equal(baseTime.Add(65*time.Second)) {
		t.Fatalf("Limiter.Allow timestamps = %v, want [%v, %v]", gotTimes, baseTime, baseTime.Add(65*time.Second))
	}
}

func TestSendNowHonoursContextCancellation(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-req.Context().Done():
		}
	}))
	defer func() {
		close(release)
		srv.Close()
	}()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "alerts.toml")
	if err := os.WriteFile(cfgPath, []byte(strings.ReplaceAll(hookCfg, "URL", srv.URL)), 0o600); err != nil {
		t.Fatal(err)
	}
	log := &DeliveryLog{Path: filepath.Join(dir, "alerts.log"), Lock: filepath.Join(dir, "alerts.rate")}
	ev, err := TestEvent(NeedsInput, dir)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		select {
		case <-started:
			cancel()
		case <-time.After(5 * time.Second):
			cancel()
		}
	}()

	start := time.Now()
	res, err := SendNow(ctx, Options{Path: cfgPath, Host: "box", Log: log, RetryWait: time.Millisecond}, ev)
	if err != nil {
		t.Fatalf("SendNow returned error: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("SendNow took %s after cancel, want prompt return", elapsed)
	}
	if len(res) != 1 || res[0].OK || !strings.Contains(res[0].Error, context.Canceled.Error()) {
		t.Fatalf("results = %+v, want failed context.Canceled result", res)
	}
}

type steppingClock struct {
	fakeClock
	step time.Duration
}

func (c *steppingClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	cur := c.now
	c.now = c.now.Add(c.step)
	return cur
}

func TestDeliverAllUsesInjectedClock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "alerts.toml")
	if err := os.WriteFile(cfgPath, []byte(strings.ReplaceAll(hookCfg, "URL", srv.URL)), 0o600); err != nil {
		t.Fatal(err)
	}
	log := &DeliveryLog{Path: filepath.Join(dir, "alerts.log"), Lock: filepath.Join(dir, "alerts.rate")}
	base := time.Date(2026, 10, 15, 10, 0, 0, 0, time.UTC)
	clk := &steppingClock{
		fakeClock: fakeClock{now: base},
		step:      25 * time.Millisecond,
	}
	ev, err := TestEvent(NeedsInput, dir)
	if err != nil {
		t.Fatal(err)
	}

	res, err := SendNow(context.Background(), Options{Path: cfgPath, Host: "box", Clock: clk, Log: log, RetryWait: time.Millisecond}, ev)
	if err != nil {
		t.Fatalf("SendNow: %v", err)
	}
	if len(res) != 1 || !res[0].OK {
		t.Fatalf("results = %+v", res)
	}
	// SendNow calls Clock.Now() once for ev.at (base), deliverAll calls it for
	// start (base+25ms) and doneAt (base+50ms).
	if res[0].MS != 25 {
		t.Errorf("res[0].MS = %d, want 25 from injected clock", res[0].MS)
	}
	entries, err := log.Tail(10)
	if err != nil {
		t.Fatal(err)
	}
	wantTime := base.Add(50 * time.Millisecond)
	if len(entries) != 1 || !entries[0].Time.Equal(wantTime) || entries[0].MS != 25 {
		t.Errorf("log entries = %+v, want Time=%v MS=25", entries, wantTime)
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestSettingsLogsInitialStatErrorAndDeduplicates(t *testing.T) {
	dir := t.TempDir()
	parentFile := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(parentFile, []byte("blocker"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(parentFile, "alerts.toml")
	log := &DeliveryLog{Path: filepath.Join(dir, "alerts.log"), Lock: filepath.Join(dir, "alerts.rate")}
	var logBuf syncBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))
	clk := newFakeClock()

	d := New(Options{Path: cfgPath, Host: "box", Clock: clk, Logger: logger, Log: log, RetryWait: time.Millisecond})
	d.Notify(Event{Event: Failed, Session: Session{ID: "abc123", Name: "s"}})
	d.Notify(Event{Event: OOM, Session: Session{ID: "abc123", Name: "s"}})
	d.Close(time.Second)

	entries, err := log.Tail(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Event != "config" || entries[0].Error == "" {
		t.Fatalf("log entries = %+v, want exactly 1 config stat error", entries)
	}
	if got := strings.Count(logBuf.String(), "cannot read the alerts file"); got != 1 {
		t.Fatalf("logger warnings = %d, want 1 (%s)", got, logBuf.String())
	}

	// Verify stat error state resets after recovery and logs again if the error recurs.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var logBuf2 syncBuffer
	log2 := &DeliveryLog{Path: filepath.Join(dir, "alerts2.log"), Lock: filepath.Join(dir, "alerts2.rate")}
	d2 := New(Options{
		Path:      cfgPath,
		Host:      "box",
		Clock:     clk,
		Logger:    slog.New(slog.NewTextHandler(&logBuf2, nil)),
		Log:       log2,
		Limiter:   &FileLimiter{Path: filepath.Join(dir, "alerts2.rate"), Max: 100, Window: time.Minute},
		RetryWait: time.Millisecond,
	})
	d2.Notify(Event{Event: Failed, Session: Session{ID: "abc123", Name: "s"}})
	deadline := time.Now().Add(5 * time.Second)
	for {
		e, _ := log2.Tail(10)
		if len(e) >= 1 && e[0].Event == "config" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("initial stat error was not logged")
		}
		time.Sleep(5 * time.Millisecond)
	}

	if err := os.Remove(parentFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(parentFile, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(strings.ReplaceAll(hookCfg, "URL", srv.URL)), 0o600); err != nil {
		t.Fatal(err)
	}
	d2.Notify(Event{Event: Failed, Session: Session{ID: "abc123", Name: "s"}})
	deadline = time.Now().Add(5 * time.Second)
	for {
		e, _ := log2.Tail(10)
		if len(e) >= 2 && e[1].Event == Failed && e[1].OK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("recovered delivery was not logged")
		}
		time.Sleep(5 * time.Millisecond)
	}

	if err := os.RemoveAll(parentFile); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(parentFile, []byte("blocker"), 0o600); err != nil {
		t.Fatal(err)
	}
	d2.Notify(Event{Event: OOM, Session: Session{ID: "abc123", Name: "s"}})
	d2.Close(time.Second)

	entries2, err := log2.Tail(10)
	if err != nil {
		t.Fatal(err)
	}
	cfgErrors := 0
	for _, e := range entries2 {
		if e.Event == "config" && e.Error != "" {
			cfgErrors++
		}
	}
	if cfgErrors != 2 {
		t.Fatalf("config error entries = %d (%+v), want 2", cfgErrors, entries2)
	}
	if got := strings.Count(logBuf2.String(), "cannot read the alerts file"); got != 2 {
		t.Fatalf("logger warnings = %d, want 2 (%s)", got, logBuf2.String())
	}
}
