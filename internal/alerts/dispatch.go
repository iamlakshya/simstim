package alerts

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
)

// Clock tells the time and runs a function later. Tests pass a fake one.
type Clock interface {
	Now() time.Time
	// AfterFunc runs f in its own goroutine after d, unless stop is called first.
	AfterFunc(d time.Duration, f func()) (stop func() bool)
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }
func (realClock) AfterFunc(d time.Duration, f func()) func() bool {
	return time.AfterFunc(d, f).Stop
}

// Options configure a Dispatcher. Each zero field takes its default.
type Options struct {
	Path      string        // the alerts file: paths.AlertsConfig()
	Host      string        // the host's name in events: the hostname
	Env       []string      // the environment of command destinations: this process's
	Dir       string        // the working folder of command destinations: the home folder
	Logger    *slog.Logger  // where problems are logged: nowhere
	Clock     Clock         // the real clock
	Limiter   Limiter       // the host-wide limit: a FileLimiter at paths.AlertsRate()
	Log       *DeliveryLog  // the delivery log at paths.AlertsLog()
	HTTP      *http.Client  // NewHTTPClient()
	RetryWait time.Duration // how long to wait before the one retry: 2 s
}

func (o *Options) fill() {
	if o.Path == "" {
		o.Path = paths.AlertsConfig()
	}
	if o.Host == "" {
		o.Host, _ = os.Hostname()
	}
	if o.Env == nil {
		o.Env = os.Environ()
	}
	if o.Dir == "" {
		o.Dir, _ = os.UserHomeDir()
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.Clock == nil {
		o.Clock = realClock{}
	}
	if o.Limiter == nil || o.Log == nil {
		_ = os.MkdirAll(paths.StateDir(), 0o700)
	}
	if o.Limiter == nil {
		o.Limiter = NewFileLimiter(paths.AlertsRate())
	}
	if o.Log == nil {
		o.Log = &DeliveryLog{Path: paths.AlertsLog(), Lock: paths.AlertsRate()}
	}
	if o.HTTP == nil {
		o.HTTP = NewHTTPClient()
	}
	if o.RetryWait == 0 {
		o.RetryWait = retryWait
	}
}

func (o *Options) sinks(set *Settings) []sink {
	e := sinkEnv{env: o.Env, dir: o.Dir, client: o.HTTP}
	out := make([]sink, len(set.Destinations))
	for i, d := range set.Destinations {
		out[i] = newSink(d, e)
	}
	return out
}

// Queue sizes and the per-session limit.
const (
	inQueue    = 64          // events waiting to be looked at
	workQueue  = 16          // events waiting to go out
	sessionGap = time.Minute // one event of a kind per session in this time, except an end
)

// Dispatcher sends one session's events to the destinations in the alerts
// file. Its methods never block the caller: events wait in small queues, and
// an event that finds its queue full is dropped.
type Dispatcher struct {
	o        Options
	in       chan Event
	work     chan job
	quit     chan struct{}
	loopDone chan struct{} // closed when loop has drained d.in and exited
	done     chan struct{} // closed when the last delivery has ended
	cancel   context.CancelFunc

	gen   atomic.Uint64 // counts the session's state changes
	typed atomic.Int64  // when a person last typed, in Unix nanoseconds
	muted atomic.Bool

	// Only the loop goroutine touches these.
	set     *Settings
	sinks   []sink
	stamp   fileStamp
	loaded  bool
	statErr string

	// Only the worker goroutine touches sent.
	sent map[string]time.Time // when each kind last went out

	mu      sync.Mutex
	closed  bool
	pending func() bool // stops the waiting needs_input
}

type job struct {
	ev    Event
	end   bool
	set   *Settings
	sinks []sink
}

type fileStamp struct {
	mod  time.Time
	size int64
}

func (s fileStamp) same(t fileStamp) bool { return s.mod.Equal(t.mod) && s.size == t.size }

// New starts a dispatcher. Close stops it.
func New(o Options) *Dispatcher {
	o.fill()
	ctx, cancel := context.WithCancel(context.Background())
	d := &Dispatcher{
		o: o, in: make(chan Event, inQueue), work: make(chan job, workQueue),
		quit: make(chan struct{}), loopDone: make(chan struct{}), done: make(chan struct{}),
		cancel: cancel, sent: map[string]time.Time{},
	}
	go d.loop(ctx)
	go d.worker(ctx)
	return d
}

// Notify queues an event. It never blocks.
func (d *Dispatcher) Notify(ev Event) {
	if d.muted.Load() {
		return
	}
	ev.at = d.o.Clock.Now()
	ev.gen = d.gen.Load()
	select {
	case d.in <- ev:
	default:
		d.o.Logger.Warn("alert dropped: too many are waiting", "event", ev.Event)
	}
}

// StateChanged tells the dispatcher that the session's state changed, so a
// needs_input still in its delay is dropped.
func (d *Dispatcher) StateChanged() { d.gen.Add(1) }

// Typed tells the dispatcher that a person typed into the session.
func (d *Dispatcher) Typed() { d.typed.Store(d.o.Clock.Now().UnixNano()) }

// TypedAt returns when a person last typed into the session, or the zero
// time if nobody has.
func (d *Dispatcher) TypedAt() time.Time {
	if n := d.typed.Load(); n != 0 {
		return time.Unix(0, n)
	}
	return time.Time{}
}

// Close drops every new event, drains immediate events already queued before
// Close, cancels any waiting needs_input delay, and waits up to wait in total
// for draining and deliveries under way. Work exceeding the budget is
// cancelled.
func (d *Dispatcher) Close(wait time.Duration) {
	if d.muted.Swap(true) {
		return
	}
	if wait < 0 {
		wait = 0
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	defer d.cancel()

	close(d.quit)
	select {
	case <-d.loopDone:
	case <-timer.C:
		d.cancel()
		d.closeWork()
		return
	}
	d.closeWork()
	select {
	case <-d.done:
	case <-timer.C:
		d.cancel()
	}
}

func (d *Dispatcher) closeWork() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	d.closed = true
	if d.pending != nil {
		d.pending()
	}
	close(d.work)
}

func (d *Dispatcher) loop(ctx context.Context) {
	defer close(d.loopDone)
	for {
		select {
		case ev := <-d.in:
			d.handle(ctx, ev, false)
		case <-d.quit:
			for {
				if ctx.Err() != nil {
					return
				}
				select {
				case ev := <-d.in:
					d.handle(ctx, ev, true)
				default:
					return
				}
			}
		}
	}
}

// handle decides what to do with one event: drop it, hold it for the delay,
// or send it. When draining is true (during Close), immediate events still go
// out and delayed needs_input events are dropped rather than arming a timer.
func (d *Dispatcher) handle(ctx context.Context, ev Event, draining bool) {
	set, sinks := d.settings(ctx)
	if set == nil || !set.wants(ev.Event) || (ev.Event == TurnDone && ev.Turn < set.MinTurn) {
		return
	}
	if ev.Event != NeedsInput || set.Delay <= 0 {
		d.fire(ctx, ev, set, sinks, true)
		return
	}
	if draining {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	if d.pending != nil {
		d.pending() // a newer needs_input replaces the waiting one
	}
	d.pending = d.o.Clock.AfterFunc(set.Delay, func() { d.fire(ctx, ev, set, sinks, false) })
}

// fire applies the noise rules, then queues the event for delivery.
func (d *Dispatcher) fire(ctx context.Context, ev Event, set *Settings, sinks []sink, immediate bool) {
	if !immediate && d.muted.Load() {
		return
	}
	if why := d.stale(ev, set); why != "" {
		d.skip(ctx, ev, why)
		return
	}
	if why := d.queue(ev, set, sinks); why != "" {
		d.skip(ctx, ev, why)
	}
}

// queue places ev on the worker queue for rate limiting and delivery. It says
// why ev could not be queued, or nothing when it was queued or the dispatcher
// is closed.
//
// Both the per-session minute and the host-wide limit are evaluated once in
// worker at delivery time, so slow deliveries never record stale enqueue
// timestamps and dropped events never consume quota. A session's end is
// outside the session's minute (decision 0026): the minute never holds an end
// back, and an end does not start it. Each run ends once, and restore and
// resume start a new run in a new holder, so each end is new. The host's limit
// still counts an end.
func (d *Dispatcher) queue(ev Event, set *Settings, sinks []sink) string {
	end := ev.ends() || ev.Event == LinkSilent || ev.Event == SecretMisuse
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return ""
	}
	select {
	case d.work <- job{ev: prepare(ev, d.o.Host, set), end: end, set: set, sinks: sinks}:
		return ""
	default:
		return "too many alerts are waiting to go out"
	}
}

// stale says why a needs_input that waited for its delay should not go out.
func (d *Dispatcher) stale(ev Event, set *Settings) string {
	if ev.Event != NeedsInput {
		return ""
	}
	if d.gen.Load() != ev.gen {
		return "the session moved on during the delay"
	}
	if set.QuietWhenTyping && d.typed.Load() > ev.at.UnixNano() {
		return "someone typed into the session during the delay"
	}
	return ""
}

func (d *Dispatcher) worker(ctx context.Context) {
	defer close(d.done)
	for j := range d.work {
		if ctx.Err() != nil {
			return
		}
		now := d.o.Clock.Now()
		if last, ok := d.sent[j.ev.Event]; ok && !j.end && now.Sub(last) < sessionGap {
			d.skip(ctx, j.ev, "this session sent one "+j.ev.Event+" in the last minute")
			continue
		}
		if !d.o.Limiter.Allow(now) {
			if ctx.Err() != nil {
				return
			}
			d.skip(ctx, j.ev, fmt.Sprintf("the host sent %d alerts in the last minute", HostLimit))
			continue
		}
		if ctx.Err() != nil {
			return
		}
		if !j.end {
			d.sent[j.ev.Event] = now
		}
		deliverAll(ctx, &d.o, j.ev, j.set, j.sinks, false)
	}
}

// settings returns the alerts file's settings, read again when the file
// changed. It returns nil when alerts are off.
func (d *Dispatcher) settings(ctx context.Context) (*Settings, []sink) {
	st, err := os.Stat(d.o.Path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			if msg := err.Error(); msg != d.statErr {
				d.statErr = msg
				d.o.Logger.Warn("alerts are off: cannot read the alerts file", "error", err)
				_ = d.o.Log.AppendContext(ctx, api.AlertLogEntry{Time: d.o.Clock.Now().UTC(), Event: "config", Error: msg})
			}
		} else {
			d.statErr = ""
		}
		d.set, d.sinks, d.loaded = nil, nil, false
		return nil, nil
	}
	d.statErr = ""
	stamp := fileStamp{mod: st.ModTime(), size: st.Size()}
	if d.loaded && stamp.same(d.stamp) {
		return d.set, d.sinks
	}
	d.stamp, d.loaded = stamp, true
	set, err := Load(d.o.Path)
	if err != nil || set == nil {
		d.set, d.sinks = nil, nil
		if err != nil {
			d.o.Logger.Warn("alerts are off: the alerts file is not valid", "error", err)
			_ = d.o.Log.AppendContext(ctx, api.AlertLogEntry{Time: d.o.Clock.Now().UTC(), Event: "config", Error: err.Error()})
		}
		return nil, nil
	}
	d.set, d.sinks = set, d.o.sinks(set)
	return d.set, d.sinks
}

// skip records an event that was not sent, and why.
func (d *Dispatcher) skip(ctx context.Context, ev Event, why string) {
	d.o.Logger.Info("alert not sent", "event", ev.Event, "why", why)
	_ = d.o.Log.AppendContext(ctx, api.AlertLogEntry{Time: d.o.Clock.Now().UTC(), Event: ev.Event, Session: ev.Session.Name, ID: ev.Session.ID, Skipped: why})
}

// prepare fills in what destinations see: the version, host, time and summary.
// It drops the detail unless the config turns it on.
func prepare(ev Event, host string, set *Settings) Event {
	ev.V = Version
	ev.Host = host
	if ev.Time == "" {
		ev.Time = ev.at.UTC().Format(time.RFC3339)
	}
	if !set.Detail {
		ev.Detail = ""
		ev.DetailFrom = ""
	}
	ev.Summary = summary(ev)
	return ev
}

// deliverAll sends ev to each destination that takes it (to every one when
// all is true), all at once, and logs each result.
func deliverAll(parentCtx context.Context, o *Options, ev Event, set *Settings, sinks []sink, all bool) []api.AlertResult {
	results := make([]*api.AlertResult, len(set.Destinations))
	var wg sync.WaitGroup
	for i, dst := range set.Destinations {
		if !all && !set.takes(i, ev.Event) {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := o.Clock.Now()
			ctx, cancel := context.WithTimeout(parentCtx, deliverTimeout)
			out, err := deliver(ctx, sinks[i], ev, o.RetryWait)
			cancel()
			doneAt := o.Clock.Now()
			r := &api.AlertResult{Type: dst.Type, Target: Target(dst), OK: err == nil, MS: doneAt.Sub(start).Milliseconds()}
			if err != nil {
				r.Error = err.Error()
				o.Logger.Warn("alert not delivered", "event", ev.Event, "type", r.Type, "target", r.Target, "error", r.Error)
			}
			results[i] = r
			if parentCtx.Err() == nil {
				_ = o.Log.AppendContext(parentCtx, api.AlertLogEntry{Time: doneAt.UTC(), Event: ev.Event, Session: ev.Session.Name, ID: ev.Session.ID,
					Type: r.Type, Target: r.Target, OK: r.OK, Error: r.Error, MS: r.MS, Output: out})
			}
		}()
	}
	wg.Wait()
	var out []api.AlertResult
	for _, r := range results {
		if r != nil {
			out = append(out, *r)
		}
	}
	return out
}

// SendNow sends ev to every destination in the alerts file at once, whatever
// their events, and ignores the delay and the limits. The test command uses it.
func SendNow(ctx context.Context, o Options, ev Event) ([]api.AlertResult, error) {
	o.fill()
	set, err := Load(o.Path)
	if err != nil {
		return nil, err
	}
	hint := brand.Name + " host alerts set <host> --ntfy https://ntfy.sh/<your-topic>"
	if set == nil {
		return nil, &Error{Msg: "alerts are off on this host: there is no alerts file", Hint: hint}
	}
	if len(set.Destinations) == 0 {
		return nil, &Error{Msg: "the alerts file names no destination", Hint: hint}
	}
	ev.at = o.Clock.Now()
	ev = prepare(ev, o.Host, set)
	return deliverAll(ctx, &o, ev, set, o.sinks(set), true), nil
}
