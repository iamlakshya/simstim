package engine

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

type listBoundStubConn struct{}

func (listBoundStubConn) NewSession(context.Context, client.NewArgs) (*client.Session, error) {
	return nil, errors.New("unused")
}
func (listBoundStubConn) Close() {}
func (listBoundStubConn) Sessions(context.Context) ([]client.Session, error) {
	return []client.Session{}, nil
}

func TestListSessionsBoundsConcurrency(t *testing.T) {
	t.Parallel()
	eng, st := newIsolatedEngine(t)
	hosts := make([]client.Host, maxBareLookupConcurrency*2)
	for i := range hosts {
		hosts[i] = client.Host{Name: fmt.Sprintf("host-%02d", i), SSH: fmt.Sprintf("host-%02d", i)}
	}
	if err := st.SaveHosts(context.Background(), hosts); err != nil {
		t.Fatal(err)
	}

	var cur, peak atomic.Int32
	eng.dial = func(ctx context.Context, _ client.Host, _ bool) (SessionConn, error) {
		n := cur.Add(1)
		for {
			prev := peak.Load()
			if n <= prev || peak.CompareAndSwap(prev, n) {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
		cur.Add(-1)
		return listBoundStubConn{}, nil
	}

	res, err := eng.ListSessions(context.Background(), ListSessionsRequest{})
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(res.Hosts) != len(hosts) {
		t.Fatalf("hosts len = %d, want %d", len(res.Hosts), len(hosts))
	}
	if got := int(peak.Load()); got > maxBareLookupConcurrency {
		t.Fatalf("peak concurrent ListSessions dials = %d, want <= %d", got, maxBareLookupConcurrency)
	}
}

func TestWatchEventsSnapshotBoundsConcurrencyCapOrderAndReportsPartialErrors(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	// 1. Concurrency bound + deterministic tie-breaking + OnError on partial failure.
	hosts := make([]client.Host, maxBareLookupConcurrency*2)
	for i := range hosts {
		hosts[i] = client.Host{Name: fmt.Sprintf("h-%02d", i), SSH: fmt.Sprintf("h-%02d", i)}
	}
	var cur, peak atomic.Int32
	eng := New(Deps{
		WatchHostEvents: func(_ context.Context, h client.Host, _ api.EventsWatchArgs, emit func(api.WatchEvent) error) error {
			n := cur.Add(1)
			for {
				prev := peak.Load()
				if n <= prev || peak.CompareAndSwap(prev, n) {
					break
				}
			}
			time.Sleep(10 * time.Millisecond)
			cur.Add(-1)
			if h.Name == "h-03" || h.Name == "h-01" {
				return errors.New("unreachable")
			}
			return emit(api.WatchEvent{Host: h.Name, Session: "s1", Event: api.EventTurnDone, Time: t0})
		},
	})

	var reported []string
	got, err := eng.WatchEventsSnapshot(context.Background(), WatchEventsRequest{
		Hosts: hosts,
		OnError: func(host string, _ error) {
			reported = append(reported, host)
		},
	})
	if err != nil {
		t.Fatalf("WatchEventsSnapshot: %v", err)
	}
	if int(peak.Load()) > maxBareLookupConcurrency {
		t.Fatalf("peak concurrent snapshot RPCs = %d, want <= %d", peak.Load(), maxBareLookupConcurrency)
	}
	if !slices.Equal(reported, []string{"h-01", "h-03"}) {
		t.Fatalf("reported partial errors = %v, want [h-01 h-03]", reported)
	}
	for i := 1; i < len(got); i++ {
		if got[i-1].Host >= got[i].Host {
			t.Fatalf("equal-timestamp events not sorted deterministically by host: %+v", got)
		}
	}

	// 2. Snapshot cap bounds noisy host output without failing.
	noisyEng := New(Deps{
		WatchHostEvents: func(_ context.Context, h client.Host, _ api.EventsWatchArgs, emit func(api.WatchEvent) error) error {
			for i := range maxSnapshotEvents + 50 {
				if err := emit(api.WatchEvent{
					Host:    h.Name,
					Session: "s1",
					Event:   api.EventTurnDone,
					Time:    t0.Add(time.Duration(i) * time.Millisecond),
				}); err != nil {
					return err
				}
			}
			return nil
		},
	})
	capped, err := noisyEng.WatchEventsSnapshot(context.Background(), WatchEventsRequest{
		Hosts:      []client.Host{{Name: "noisy", SSH: "noisy"}},
		SingleHost: true,
	})
	if err != nil {
		t.Fatalf("noisy WatchEventsSnapshot: %v", err)
	}
	if len(capped) != maxSnapshotEvents {
		t.Fatalf("capped snapshot len = %d, want %d", len(capped), maxSnapshotEvents)
	}

	// 3. Multi-host snapshot accumulation stays bounded at maxSnapshotEvents
	// during merge rather than growing linearly with host count.
	c := newBoundedSnapshotCollector(5)
	for hIdx := range 4 {
		batch := make([]api.WatchEvent, 0, 5)
		for j := range 5 {
			batch = append(batch, api.WatchEvent{
				Host:    fmt.Sprintf("m-%d", hIdx),
				Session: fmt.Sprintf("s-%d", j),
				Event:   api.EventTurnDone,
				Time:    t0.Add(time.Duration(hIdx*5+j) * time.Second),
			})
		}
		c.AddBatch(batch)
		if len(c.heap) > 5 {
			t.Fatalf("collector heap grew to %d after host %d, want <= 5", len(c.heap), hIdx)
		}
	}
	top5 := c.Events()
	if len(top5) != 5 || !top5[0].Time.Equal(t0.Add(15*time.Second)) || !top5[4].Time.Equal(t0.Add(19*time.Second)) {
		t.Fatalf("bounded collector retained wrong newest window: %+v", top5)
	}
}

func TestWatchEventsFollowReportsDroppedHostStream(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	var failedHosts []string
	errReported := make(chan struct{}, 1)
	eng := New(Deps{
		WatchHostEvents: func(wctx context.Context, h client.Host, _ api.EventsWatchArgs, emit func(api.WatchEvent) error) error {
			if h.Name == "bad" {
				return errors.New("broken ssh")
			}
			_ = emit(api.WatchEvent{Host: h.Name, Session: "s1", Event: api.EventSandboxReady})
			<-wctx.Done()
			return wctx.Err()
		},
	})

	err := eng.WatchEvents(ctx, WatchEventsRequest{
		Hosts:  []client.Host{{Name: "good", SSH: "good"}, {Name: "bad", SSH: "bad"}},
		Follow: true,
		OnError: func(host string, _ error) {
			mu.Lock()
			failedHosts = append(failedHosts, host)
			mu.Unlock()
			select {
			case errReported <- struct{}{}:
			default:
			}
			cancel()
		},
	}, func(api.WatchEvent) error { return nil })
	if err != nil {
		t.Fatalf("WatchEvents follow: %v", err)
	}
	select {
	case <-errReported:
	default:
		t.Fatal("OnError was not called for dropped host stream")
	}
	mu.Lock()
	gotFailed := slices.Clone(failedHosts)
	mu.Unlock()
	if !slices.Equal(gotFailed, []string{"bad"}) {
		t.Fatalf("failedHosts = %v, want [bad]", gotFailed)
	}

	// Without OnError, a failed host during multi-host follow cancels the
	// remaining host streams and returns an error instead of hiding the loss.
	errNoCB := eng.WatchEvents(context.Background(), WatchEventsRequest{
		Hosts:  []client.Host{{Name: "good", SSH: "good"}, {Name: "bad", SSH: "bad"}},
		Follow: true,
	}, func(api.WatchEvent) error { return nil })
	var ee *Error
	if !errors.As(errNoCB, &ee) || ee.Code != "events_partial_failed" || ee.Kind != client.KindFailed {
		t.Fatalf("WatchEvents follow(without OnError) err = %v, want events_partial_failed", errNoCB)
	}
}

type sendTimeoutSpyConn struct {
	*client.Conn
	mu          sync.Mutex
	hasDeadline bool
	remaining   time.Duration
}

func (s *sendTimeoutSpyConn) RawClientConn() *client.Conn { return s.Conn }

func (s *sendTimeoutSpyConn) SendText(ctx context.Context, _ string, _ string, _ bool) error {
	s.mu.Lock()
	if dl, ok := ctx.Deadline(); ok {
		s.hasDeadline = true
		s.remaining = time.Until(dl)
	}
	s.mu.Unlock()
	return errors.New("stop after recording deadline")
}

type eventsWatchStreamTransport struct {
	*clienttest.Transport
	starts atomic.Int32
}

type streamBridgeProc struct {
	in   *io.PipeWriter
	out  *io.PipeReader
	done chan struct{}
}

func (p *streamBridgeProc) Stdin() io.WriteCloser { return p.in }
func (p *streamBridgeProc) Stdout() io.Reader     { return p.out }
func (p *streamBridgeProc) Stderr() string        { return "" }
func (p *streamBridgeProc) Wait() error           { <-p.done; return nil }
func (p *streamBridgeProc) Kill()                 { _ = p.in.Close(); _ = p.out.Close() }

type dummyNetAddr struct{}

func (dummyNetAddr) Network() string { return "pipe" }
func (dummyNetAddr) String() string  { return "pipe" }

type bufioPipeRWC struct {
	r  *bufio.Reader
	rc io.Closer
	w  io.WriteCloser
}

func (c bufioPipeRWC) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c bufioPipeRWC) Write(p []byte) (int, error)      { return c.w.Write(p) }
func (c bufioPipeRWC) Close() error                     { _ = c.rc.Close(); return c.w.Close() }
func (c bufioPipeRWC) LocalAddr() net.Addr              { return dummyNetAddr{} }
func (c bufioPipeRWC) RemoteAddr() net.Addr             { return dummyNetAddr{} }
func (c bufioPipeRWC) SetDeadline(time.Time) error      { return nil }
func (c bufioPipeRWC) SetReadDeadline(time.Time) error  { return nil }
func (c bufioPipeRWC) SetWriteDeadline(time.Time) error { return nil }

func (t *eventsWatchStreamTransport) Start(ctx context.Context, remote string) (client.Proc, error) {
	if t.starts.Add(1) == 1 {
		return t.Transport.Start(ctx, remote)
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	p := &streamBridgeProc{in: inW, out: outR, done: make(chan struct{})}
	stop := context.AfterFunc(ctx, p.Kill)
	go func() {
		defer close(p.done)
		defer stop()
		defer func() { _ = outW.Close(); _ = inR.Close() }()
		br := bufio.NewReader(inR)
		pw := proto.NewWriter(outW)
		if f, err := proto.Read(br); err != nil || f.Type != proto.THello {
			return
		}
		_ = pw.WriteJSON(proto.THello, proto.Hello{
			Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version,
			Role: "bridge", Features: []string{api.FeatureEvents},
		})
		f, err := proto.Read(br)
		if err != nil || f.Type != proto.TRequest {
			return
		}
		var req proto.Request
		_ = json.Unmarshal(f.Payload, &req)
		_ = pw.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true})
		lnk := link.New(bufioPipeRWC{r: br, rc: inR, w: outW}, link.Supervisor, link.Options{
			Opener:               link.BridgeOpener(),
			AllowVersionMismatch: true,
			MaxSupervisorStreams: 4,
			MaxGuestStreams:      1,
		})
		defer lnk.Close()
		octx, ocancel := context.WithTimeout(ctx, 5*time.Second)
		st, err := lnk.Open(octx, link.KindEvents, nil)
		ocancel()
		if err != nil {
			return
		}
		defer st.Close()
		<-lnk.Done()
	}()
	return p, nil
}

func TestSendSessionWithWaitAppliesOpTimeoutToSendText(t *testing.T) {
	t.Parallel()
	tr := &eventsWatchStreamTransport{
		Transport: &clienttest.Transport{
			Features: []string{api.FeatureEvents},
			Sessions: []client.Session{{ID: "abcd2345", Name: "app", State: api.StateIdle, Alive: true}},
		},
	}
	prov := fakeEngineProvider{name: "fake", lc: clienttest.NewMachine(client.MachineRunning, tr)}
	eng, st := newIsolatedEngine(t, prov)
	h := client.Host{Name: "box", Machine: &client.Machine{Provider: "fake", ID: "fake-1"}}
	if err := st.SaveHost(context.Background(), h); err != nil {
		t.Fatal(err)
	}

	var spy *sendTimeoutSpyConn
	eng.dial = func(ctx context.Context, host client.Host, interactive bool) (SessionConn, error) {
		cc, err := client.Dial(eng.clientCtx(ctx), host, interactive)
		if err != nil {
			return nil, err
		}
		spy = &sendTimeoutSpyConn{Conn: cc}
		return spy, nil
	}

	// Pass context.Background() (no deadline) and Timeout=0 (unlimited wait);
	// BeforeWait must still bound SendText with defaultOpTimeout.
	_, err := eng.SendSession(context.Background(), SendSessionRequest{
		Session:    "box/app",
		Text:       "hello",
		Wait:       api.StateIdle,
		Timeout:    0,
		TimeoutSet: true,
	})
	if err == nil {
		t.Fatal("expected spy error")
	}
	if spy == nil || !spy.hasDeadline || spy.remaining <= 0 || spy.remaining > defaultOpTimeout+time.Second {
		t.Fatalf("SendText deadline not bounded to defaultOpTimeout: err=%v starts=%d spy=%+v", err, tr.starts.Load(), spy)
	}
}
