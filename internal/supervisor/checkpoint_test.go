package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/wall/chv"
)

func TestParseEventRefsCleansAndCaps(t *testing.T) {
	oid1 := strings.Repeat("a", 40)
	oid2 := strings.Repeat("b", 64)
	refs := map[string]string{
		"main":         oid1,
		"sha256":       oid2,
		"bad-oid":      "not-a-hex-oid",
		"ctrl\x1b[31m": oid1,
		"":             oid1,
	}
	for i := range MaxClaimRefs + 20 {
		refs[fmt.Sprintf("b%03d", i)] = oid1
	}
	raw, err := json.Marshal(guest.Event{Type: "refs", Session: "abcd2345", Refs: refs})
	if err != nil {
		t.Fatal(err)
	}
	ev, err := ParseEvent(raw)
	if err != nil {
		t.Fatalf("ParseEvent refs: %v", err)
	}
	if len(ev.Refs) > MaxClaimRefs {
		t.Fatalf("len(ev.Refs) = %d, want <= %d", len(ev.Refs), MaxClaimRefs)
	}
	if _, ok := ev.Refs["bad-oid"]; ok {
		t.Errorf("invalid OID was not dropped")
	}
	if _, ok := ev.Refs[""]; ok {
		t.Errorf("empty branch key was not dropped")
	}
	for k := range ev.Refs {
		if strings.Contains(k, "\x1b") {
			t.Errorf("ANSI escape survived in ref key %q", k)
		}
	}
}

// checkpointTestFixture creates a Supervisor with a fake microvm disk and an
// in-memory guest ctl stream that responds to freeze/thaw/refs requests.
type checkpointTestFixture struct {
	s         *Supervisor
	id        string
	diskPath  string
	nowMu     sync.Mutex
	curTime   time.Time
	freezes   atomic.Int32
	thaws     atomic.Int32
	orderMu   sync.Mutex
	events    []string
	closeLink func()
}

func newCheckpointTestFixture(t *testing.T, keep int, opt Options) *checkpointTestFixture {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(tmp, "run"))
	if err := os.MkdirAll(filepath.Join(tmp, "run"), 0o700); err != nil {
		t.Fatal(err)
	}

	id := "abcd2345"
	if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
		t.Fatal(err)
	}
	diskPath := paths.SessionDisk(id)
	if err := os.WriteFile(diskPath, []byte("disk-state-0"), 0o600); err != nil {
		t.Fatal(err)
	}

	k := keep
	m := &host.Manifest{
		Schema: 1,
		ID:     id,
		Name:   "cp-test",
		Agent:  host.AgentInfo{Kind: "claude", AgentSessionID: "conv-1", IDSource: "hook"},
		Limits: host.Limits{DiskMax: 10 << 30},
		Wall: &host.WallRecord{
			Level:       api.LevelMicroVM,
			Driver:      chv.DriverName,
			Checkpoints: &k,
		},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	supConn, guestConn := net.Pipe()
	supLink := link.New(supConn, link.Supervisor, link.Options{})
	guestLink := link.New(guestConn, link.Guest, link.Options{})

	fx := &checkpointTestFixture{
		id:       id,
		diskPath: diskPath,
		curTime:  time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC),
	}

	// Serve ctl stream on guest side.
	ctlAccepted := make(chan struct{})
	go func() {
		st, err := guestLink.Accept(context.Background())
		if err != nil {
			return
		}
		defer st.Close()
		close(ctlAccepted)
		rd := bufio.NewReader(st)
		w := proto.NewWriter(st)
		for {
			f, err := proto.Read(rd)
			if err != nil {
				return
			}
			if f.Type != proto.TRequest {
				continue
			}
			var req proto.Request
			if json.Unmarshal(f.Payload, &req) != nil {
				continue
			}
			switch req.Op {
			case "freeze":
				fx.freezes.Add(1)
				fx.record("freeze")
				var freq guest.FreezeReq
				_ = json.Unmarshal(req.Args, &freq)
				res, _ := json.Marshal(guest.FreezeResp{Frozen: true, Renewed: freq.Renew, MaxMS: 5000})
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
			case "thaw":
				fx.thaws.Add(1)
				fx.record("thaw")
				res, _ := json.Marshal(map[string]bool{"thawed": true})
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctl, err := supLink.Open(ctx, link.KindCtl, nil)
	if err != nil {
		t.Fatalf("open ctl: %v", err)
	}
	<-ctlAccepted

	lf, err := host.OpenRotatingLog(paths.SupervisorLog(id))
	if err != nil {
		t.Fatal(err)
	}
	aud, err := openAuditLog(paths.AuditLog(id))
	if err != nil {
		t.Fatal(err)
	}

	if opt.Clock == nil {
		opt.Clock = func() time.Time {
			fx.nowMu.Lock()
			defer fx.nowMu.Unlock()
			return fx.curTime
		}
	}
	if opt.ProbeReflinkFunc == nil {
		opt.ProbeReflinkFunc = func(string) (bool, string) { return true, "xfs" }
	}
	if opt.CloneFileFunc == nil {
		opt.CloneFileFunc = func(dst, src string) (bool, error) {
			fx.record("clone")
			b, err := os.ReadFile(src)
			if err != nil {
				return false, err
			}
			return true, os.WriteFile(dst, b, 0o600)
		}
	}
	if opt.DiskUsageFunc == nil {
		opt.DiskUsageFunc = func(string) (int64, int64, bool) {
			return 100 << 30, 200 << 30, true
		}
	}

	s := &Supervisor{
		id:       id,
		opt:      opt.withDefaults(),
		log:      host.NewSessionLogger(lf),
		audit:    aud,
		link:     supLink,
		ctl:      ctl,
		ctlW:     proto.NewWriter(ctl),
		limiter:  newEventLimiter(MaxCtlEventsPerSec),
		pending:  map[uint64]ctlPending{},
		m:        m,
		sessions: map[string]*sandboxSession{id: {id: id, m: m}},
		doneCh:   make(chan struct{}),
		ctlDone:  make(chan struct{}),
	}
	s.wg.Add(1)
	go s.ctlReadLoop()

	fx.s = s
	fx.closeLink = func() {
		close(s.doneCh)
		_ = ctl.Close()
		_ = supLink.Close()
		_ = guestLink.Close()
		_ = supConn.Close()
		_ = guestConn.Close()
		s.cpWG.Wait()
		s.wg.Wait()
		_ = aud.Close()
		_ = lf.Close()
	}
	t.Cleanup(fx.closeLink)
	return fx
}

func (fx *checkpointTestFixture) record(ev string) {
	fx.orderMu.Lock()
	fx.events = append(fx.events, ev)
	fx.orderMu.Unlock()
}

func (fx *checkpointTestFixture) advance(d time.Duration) {
	fx.nowMu.Lock()
	fx.curTime = fx.curTime.Add(d)
	fx.nowMu.Unlock()
}

func TestSupervisorCheckpointFlowRateLimitAndRetention(t *testing.T) {
	fx := newCheckpointTestFixture(t, 2, Options{
		CheckpointCooldown: 30 * time.Second,
	})

	// Send a refs claim before turn 1.
	oid1 := strings.Repeat("1", 40)
	fx.s.applyGuestEvent(guest.Event{
		Type:    "refs",
		Session: fx.id,
		Refs:    map[string]string{"main": oid1},
	})
	fx.s.applyGuestEvent(guest.Event{
		Type:    "alert",
		Session: fx.id,
		Kind:    alerts.TurnDone,
		TurnNS:  int64(4 * time.Second),
	})
	fx.s.cpWG.Wait()

	recs, err := host.LoadCheckpoints(fx.id)
	if err != nil || len(recs) != 1 {
		t.Fatalf("after turn 1: recs=%d err=%v, want 1", len(recs), err)
	}
	if recs[0].Refs["main"] != oid1 {
		t.Errorf("cp1 refs = %v, want main=%s", recs[0].Refs, oid1)
	}
	if recs[0].AgentSessions[fx.id].AgentSessionID != "conv-1" {
		t.Errorf("cp1 agent_sessions = %+v, want conv-1", recs[0].AgentSessions)
	}
	if got := strings.Join(fx.events, ","); got != "freeze,clone,thaw" {
		t.Errorf("event order = %q, want freeze,clone,thaw", got)
	}

	// Turn 2 after only 10s: rate-limited (30s cooldown), must be skipped.
	fx.advance(10 * time.Second)
	fx.s.applyGuestEvent(guest.Event{Type: "alert", Session: fx.id, Kind: alerts.TurnDone, TurnNS: int64(2 * time.Second)})
	fx.s.cpWG.Wait()
	if recs, _ := host.LoadCheckpoints(fx.id); len(recs) != 1 {
		t.Fatalf("rate-limited turn created checkpoint: len=%d", len(recs))
	}

	// Turn 3 after +25s (35s total): allowed, with updated disk & agent ID.
	fx.advance(25 * time.Second)
	_ = os.WriteFile(fx.diskPath, []byte("disk-state-2"), 0o600)
	fx.s.mu.Lock()
	fx.s.m.Agent.AgentSessionID = "conv-2"
	fx.s.mu.Unlock()
	oid2 := strings.Repeat("2", 40)
	fx.s.applyGuestEvent(guest.Event{Type: "refs", Session: fx.id, Refs: map[string]string{"main": oid2}})
	fx.s.applyGuestEvent(guest.Event{Type: "alert", Session: fx.id, Kind: alerts.TurnDone, TurnNS: int64(3 * time.Second)})
	fx.s.cpWG.Wait()

	// Turn 4 after +35s: third checkpoint must prune oldest (keep = 2).
	fx.advance(35 * time.Second)
	_ = os.WriteFile(fx.diskPath, []byte("disk-state-3"), 0o600)
	fx.s.applyGuestEvent(guest.Event{Type: "alert", Session: fx.id, Kind: alerts.TurnDone, TurnNS: int64(5 * time.Second)})
	fx.s.cpWG.Wait()

	recs, err = host.LoadCheckpoints(fx.id)
	if err != nil || len(recs) != 2 {
		t.Fatalf("after 3 checkpoints with keep=2: len=%d err=%v", len(recs), err)
	}
	// Verify disk content of newest (#1) is disk-state-3 and #2 is disk-state-2.
	b0, _ := os.ReadFile(host.CheckpointDiskPath(fx.id, recs[0].Name))
	b1, _ := os.ReadFile(host.CheckpointDiskPath(fx.id, recs[1].Name))
	if string(b0) != "disk-state-3" || string(b1) != "disk-state-2" {
		t.Errorf("retained disks = (%q, %q), want (disk-state-3, disk-state-2)", b0, b1)
	}

	// Verify audit.jsonl recorded checkpoint entries and supervisor.log recorded duration_ms.
	audBytes, err := os.ReadFile(paths.AuditLog(fx.id))
	if err != nil || !strings.Contains(string(audBytes), `"event":"checkpoint"`) {
		t.Errorf("audit log missing checkpoint event: err=%v\n%s", err, audBytes)
	}
	logBytes, err := os.ReadFile(paths.SupervisorLog(fx.id))
	if err != nil || !strings.Contains(string(logBytes), "checkpoint saved") || !strings.Contains(string(logBytes), "duration_ms") {
		t.Errorf("supervisor.log missing checkpoint duration: err=%v\n%s", err, logBytes)
	}
}

func TestSupervisorCheckpointLowDiskAndNoReflink(t *testing.T) {
	t.Run("low disk skips and marks checkpoints paused", func(t *testing.T) {
		var low atomic.Bool
		low.Store(true)
		fx := newCheckpointTestFixture(t, 10, Options{
			CheckpointCooldown: 30 * time.Second,
			DiskUsageFunc: func(string) (int64, int64, bool) {
				if low.Load() {
					return 5 << 30, 100 << 30, true // below 10 GiB disk_max
				}
				return 50 << 30, 100 << 30, true
			},
		})
		fx.s.applyGuestEvent(guest.Event{Type: "alert", Session: fx.id, Kind: alerts.TurnDone, TurnNS: int64(time.Second)})
		fx.s.cpWG.Wait()

		if fx.freezes.Load() != 0 {
			t.Fatalf("low-disk skip froze guest: freezes=%d", fx.freezes.Load())
		}
		saved, err := host.LoadManifest(fx.id)
		if err != nil || saved.Wall.CheckpointsPaused != "low disk" {
			t.Fatalf("CheckpointsPaused = %q, err=%v, want \"low disk\"", saved.Wall.CheckpointsPaused, err)
		}

		// Once disk space recovers, next checkpoint succeeds and clears paused flag.
		low.Store(false)
		fx.advance(35 * time.Second)
		fx.s.applyGuestEvent(guest.Event{Type: "alert", Session: fx.id, Kind: alerts.TurnDone, TurnNS: int64(time.Second)})
		fx.s.cpWG.Wait()

		saved, _ = host.LoadManifest(fx.id)
		if saved.Wall.CheckpointsPaused != "" {
			t.Errorf("CheckpointsPaused did not clear after recovery: %q", saved.Wall.CheckpointsPaused)
		}
		if recs, _ := host.LoadCheckpoints(fx.id); len(recs) != 1 {
			t.Errorf("recovered checkpoint count = %d, want 1", len(recs))
		}
	})

	t.Run("unsupported reflink turns checkpoints off with reason", func(t *testing.T) {
		fx := newCheckpointTestFixture(t, 10, Options{
			ProbeReflinkFunc: func(string) (bool, string) { return false, "ext4" },
		})
		fx.s.applyGuestEvent(guest.Event{Type: "alert", Session: fx.id, Kind: alerts.TurnDone, TurnNS: int64(time.Second)})
		fx.s.cpWG.Wait()

		if fx.freezes.Load() != 0 {
			t.Fatalf("non-reflink filesystem froze guest: freezes=%d", fx.freezes.Load())
		}
		saved, err := host.LoadManifest(fx.id)
		if err != nil || saved.Wall.CheckpointsOff != "ext4 cannot clone files" {
			t.Fatalf("CheckpointsOff = %q, err=%v, want \"ext4 cannot clone files\"", saved.Wall.CheckpointsOff, err)
		}
	})

	t.Run("sandbox.checkpoints = 0 never checkpoints", func(t *testing.T) {
		fx := newCheckpointTestFixture(t, 0, Options{})
		fx.s.applyGuestEvent(guest.Event{Type: "alert", Session: fx.id, Kind: alerts.TurnDone, TurnNS: int64(time.Second)})
		fx.s.cpWG.Wait()

		if fx.freezes.Load() != 0 {
			t.Fatalf("checkpoints=0 froze guest: freezes=%d", fx.freezes.Load())
		}
	})
}
