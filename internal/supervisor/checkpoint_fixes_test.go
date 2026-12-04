package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/wall/chv"
)

func TestCheckpointRenewsFreezeDuringSlowCopy(t *testing.T) {
	fx := newCheckpointTestFixture(t, 5, Options{
		CheckpointFreezeMaxMS: 40,
		ProbeReflinkFunc:      func(string) (bool, string) { return true, "btrfs" },
		DiskUsageFunc:         func(string) (int64, int64, bool) { return 100 << 30, 200 << 30, true },
		CloneFileFunc: func(dst, src string) (bool, error) {
			time.Sleep(110 * time.Millisecond)
			b, err := os.ReadFile(src)
			if err != nil {
				return false, err
			}
			return true, os.WriteFile(dst, b, 0o600)
		},
	})

	name, _, saved := fx.s.freezeAndCloneCheckpoint(paths.SessionDir(fx.id), fx.curTime, int64(time.Second))
	if !saved || name == "" {
		t.Fatalf("expected slow checkpoint with working freeze renewal to succeed, saved=%v name=%q", saved, name)
	}
	if freezes := fx.freezes.Load(); freezes < 2 {
		t.Fatalf("freezes = %d, want >= 2 (initial freeze + renewal)", freezes)
	}
}

func TestCheckpointDiscardsWhenFreezeRenewalFails(t *testing.T) {
	tmp := testhome.TempDir(t, "cpf-")
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "st"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "dt"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(tmp, "rn"))

	id := host.NewID()
	if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.SessionDisk(id), []byte("disk-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	k := 5
	m := &host.Manifest{
		Schema: 1, ID: id, Name: "cp-renew-fail",
		Wall: &host.WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName, Checkpoints: &k},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	supConn, guestConn := net.Pipe()
	supLink := link.New(supConn, link.Supervisor, link.Options{})
	guestLink := link.New(guestConn, link.Guest, link.Options{})
	t.Cleanup(func() {
		_ = supLink.Close()
		_ = guestLink.Close()
	})

	var freezes atomic.Int32
	go func() {
		st, err := guestLink.Accept(context.Background())
		if err != nil {
			return
		}
		defer st.Close()
		rd := bufio.NewReader(st)
		w := proto.NewWriter(st)
		for {
			f, err := proto.Read(rd)
			if err != nil {
				return
			}
			var req proto.Request
			if json.Unmarshal(f.Payload, &req) != nil {
				continue
			}
			switch req.Op {
			case "freeze":
				if freezes.Add(1) == 1 {
					res, _ := json.Marshal(guest.FreezeResp{Frozen: true, MaxMS: 40})
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
				} else {
					// Renewal fails: guest already thawed.
					_ = w.WriteJSON(proto.TResponse, proto.Response{
						ID:    req.ID,
						Error: &proto.Error{Code: "freeze_expired", Message: "watchdog thawed"},
					})
				}
			case "thaw":
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true})
			}
		}
	}()

	ctl, err := supLink.Open(context.Background(), link.KindCtl, nil)
	if err != nil {
		t.Fatal(err)
	}
	lf, _ := host.OpenRotatingLog(paths.SupervisorLog(id))
	t.Cleanup(func() { _ = lf.Close() })

	s := &Supervisor{
		id:      id,
		m:       m,
		link:    supLink,
		ctl:     ctl,
		ctlW:    proto.NewWriter(ctl),
		pending: map[uint64]ctlPending{},
		ctlDone: make(chan struct{}),
		log:     host.NewSessionLogger(lf),
		opt: Options{
			CheckpointFreezeMaxMS: 40,
			ProbeReflinkFunc:      func(string) (bool, string) { return true, "btrfs" },
			DiskUsageFunc:         func(string) (int64, int64, bool) { return 100 << 30, 200 << 30, true },
			CloneFileFunc: func(dst, src string) (bool, error) {
				time.Sleep(100 * time.Millisecond)
				b, err := os.ReadFile(src)
				if err != nil {
					return false, err
				}
				return true, os.WriteFile(dst, b, 0o600)
			},
		},
	}
	s.wg.Add(1)
	go s.ctlReadLoop()

	cpName, _, saved := s.freezeAndCloneCheckpoint(paths.SessionDir(id), time.Now().UTC(), int64(time.Second))
	if saved || cpName != "" {
		t.Fatalf("expected checkpoint to be discarded when freeze renewal failed, got saved=%v name=%q", saved, cpName)
	}
	entries, err := os.ReadDir(paths.CheckpointsDir(id))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected discarded checkpoint files to be removed, found %d entries", len(entries))
	}
}

func TestOwnAccountCheckpointProbesSlotDir(t *testing.T) {
	tmp := testhome.TempDir(t, "cps-")
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "st"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "dt"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(tmp, "rn"))

	slotVMs := filepath.Join(tmp, "slot-vms")
	restoreSlot := host.SetSlotVMsDirForTest(slotVMs)
	defer restoreSlot()

	id := host.NewID()
	slotDir := filepath.Join(slotVMs, id)
	if err := os.MkdirAll(slotDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
		t.Fatal(err)
	}
	m := &host.Manifest{
		Schema: 1, ID: id,
		Wall: &host.WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName, OwnAccount: true},
	}
	_ = m.Save()
	lf, _ := host.OpenRotatingLog(paths.SupervisorLog(id))
	t.Cleanup(func() { _ = lf.Close() })

	var probedDir string
	s := &Supervisor{
		id:  id,
		m:   m,
		log: host.NewSessionLogger(lf),
		opt: Options{
			ProbeReflinkFunc: func(dir string) (bool, string) {
				probedDir = dir
				return true, "btrfs"
			},
		},
	}
	if !s.ensureCheckpointReflink(paths.SessionDir(id), true) {
		t.Fatalf("ensureCheckpointReflink = false, want true")
	}
	if probedDir != slotDir {
		t.Fatalf("probedDir = %q, want slotDir %q", probedDir, slotDir)
	}
}

func TestHandleRefsUsesClockAndMarksDirty(t *testing.T) {
	fixedTime := time.Date(2026, 6, 15, 12, 30, 0, 0, time.UTC)
	oid := strings.Repeat("a", 40)

	supConn, guestConn := net.Pipe()
	supLink := link.New(supConn, link.Supervisor, link.Options{})
	guestLink := link.New(guestConn, link.Guest, link.Options{})
	t.Cleanup(func() {
		_ = supLink.Close()
		_ = guestLink.Close()
	})
	go func() {
		st, err := guestLink.Accept(context.Background())
		if err != nil {
			return
		}
		defer st.Close()
		rd := bufio.NewReader(st)
		w := proto.NewWriter(st)
		for {
			f, err := proto.Read(rd)
			if err != nil {
				return
			}
			var req proto.Request
			if json.Unmarshal(f.Payload, &req) == nil && req.Op == "refs" {
				res, _ := json.Marshal(guest.RefsResp{Refs: map[string]string{"main": oid}})
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
			}
		}
	}()

	ctl, err := supLink.Open(context.Background(), link.KindCtl, nil)
	if err != nil {
		t.Fatal(err)
	}
	id := host.NewID()
	s := &Supervisor{
		id:      id,
		m:       &host.Manifest{Schema: 1, ID: id},
		link:    supLink,
		ctl:     ctl,
		ctlW:    proto.NewWriter(ctl),
		pending: map[uint64]ctlPending{},
		ctlDone: make(chan struct{}),
		opt:     Options{Clock: func() time.Time { return fixedTime }},
	}
	s.wg.Add(1)
	go s.ctlReadLoop()

	var respBuf bytes.Buffer
	s.handleRefs(proto.NewWriter(&respBuf), proto.Request{ID: 1, Op: "refs"})
	resp := readSingleProtoResp(t, &respBuf)
	if !resp.OK {
		t.Fatalf("handleRefs failed: %+v", resp.Error)
	}
	s.mu.Lock()
	dirty := s.dirty
	updatedAt := s.m.Guest.UpdatedAt
	gotOID := s.m.LastRefs["main"]
	s.mu.Unlock()
	if !dirty {
		t.Fatalf("expected handleRefs to mark s.dirty=true")
	}
	if !updatedAt.Equal(fixedTime) {
		t.Fatalf("Guest.UpdatedAt = %v, want %v", updatedAt, fixedTime)
	}
	if gotOID != oid {
		t.Fatalf("LastRefs[main] = %q, want %q", gotOID, oid)
	}
}

func TestOwnAccountCheckpointCancelsLauncherCopyWhenFreezeRenewalFails(t *testing.T) {
	tmp := testhome.TempDir(t, "cpcancel-")
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "st"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "dt"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(tmp, "rn"))

	id := host.NewID()
	if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
		t.Fatal(err)
	}
	k := 5
	m := &host.Manifest{
		Schema: 1, ID: id, Name: "cp-cancel-own",
		Wall: &host.WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName, OwnAccount: true, Checkpoints: &k},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	var copyCanceled atomic.Bool
	restoreLauncher := host.SetSeparateAccountsForTest(true, func(ctx context.Context, _ []byte, _ io.Reader) (host.LauncherResp, error) {
		<-ctx.Done()
		copyCanceled.Store(true)
		return host.LauncherResp{}, ctx.Err()
	})
	defer restoreLauncher()

	supConn, guestConn := net.Pipe()
	supLink := link.New(supConn, link.Supervisor, link.Options{})
	guestLink := link.New(guestConn, link.Guest, link.Options{})
	t.Cleanup(func() {
		_ = supLink.Close()
		_ = guestLink.Close()
	})

	var freezes atomic.Int32
	go func() {
		st, err := guestLink.Accept(context.Background())
		if err != nil {
			return
		}
		defer st.Close()
		rd := bufio.NewReader(st)
		w := proto.NewWriter(st)
		for {
			f, err := proto.Read(rd)
			if err != nil {
				return
			}
			var req proto.Request
			if json.Unmarshal(f.Payload, &req) != nil {
				continue
			}
			switch req.Op {
			case "freeze":
				if freezes.Add(1) == 1 {
					res, _ := json.Marshal(guest.FreezeResp{Frozen: true, MaxMS: 40})
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
				} else {
					_ = w.WriteJSON(proto.TResponse, proto.Response{
						ID:    req.ID,
						Error: &proto.Error{Code: "freeze_expired", Message: "watchdog thawed"},
					})
				}
			case "thaw":
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true})
			}
		}
	}()

	ctl, err := supLink.Open(context.Background(), link.KindCtl, nil)
	if err != nil {
		t.Fatal(err)
	}
	lf, _ := host.OpenRotatingLog(paths.SupervisorLog(id))
	t.Cleanup(func() { _ = lf.Close() })

	s := &Supervisor{
		id:      id,
		m:       m,
		link:    supLink,
		ctl:     ctl,
		ctlW:    proto.NewWriter(ctl),
		pending: map[uint64]ctlPending{},
		ctlDone: make(chan struct{}),
		log:     host.NewSessionLogger(lf),
		opt: Options{
			CheckpointFreezeMaxMS: 40,
			ProbeReflinkFunc:      func(string) (bool, string) { return true, "btrfs" },
			DiskUsageFunc:         func(string) (int64, int64, bool) { return 100 << 30, 200 << 30, true },
		},
	}
	s.wg.Add(1)
	go s.ctlReadLoop()

	start := time.Now()
	cpName, _, saved := s.freezeAndCloneCheckpoint(paths.SessionDir(id), time.Now().UTC(), int64(time.Second))
	elapsed := time.Since(start)
	if saved || cpName != "" {
		t.Fatalf("expected checkpoint to abort on freeze renewal failure, got saved=%v name=%q", saved, cpName)
	}
	if !copyCanceled.Load() {
		t.Fatalf("expected LauncherCopy ctx to be canceled when freeze renewal failed")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("freezeAndCloneCheckpoint took %v after renewal failure, want prompt cancellation", elapsed)
	}

	// Late or invalid initial FreezeResp (e.g. MaxMS smaller than elapsed time or Frozen=false)
	// must be rejected before starting any disk copy.
	supPipe2, guestPipe2 := net.Pipe()
	supLink2 := link.New(supPipe2, link.Supervisor, link.Options{})
	guestLink2 := link.New(guestPipe2, link.Guest, link.Options{})
	t.Cleanup(func() {
		_ = supLink2.Close()
		_ = guestLink2.Close()
	})
	var thaws2 atomic.Int32
	go func() {
		st, err := guestLink2.Accept(context.Background())
		if err != nil {
			return
		}
		defer st.Close()
		rd := bufio.NewReader(st)
		w := proto.NewWriter(st)
		for {
			f, err := proto.Read(rd)
			if err != nil {
				return
			}
			var req proto.Request
			if json.Unmarshal(f.Payload, &req) != nil {
				continue
			}
			switch req.Op {
			case "freeze":
				// Delay 30ms then reply with a tiny 10ms lease that has already expired.
				time.Sleep(30 * time.Millisecond)
				res, _ := json.Marshal(guest.FreezeResp{Frozen: true, MaxMS: 10})
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
			case "thaw":
				thaws2.Add(1)
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true})
			}
		}
	}()
	ctl2, err := supLink2.Open(context.Background(), link.KindCtl, nil)
	if err != nil {
		t.Fatal(err)
	}
	s2 := &Supervisor{
		id:      id,
		m:       m,
		link:    supLink2,
		ctl:     ctl2,
		ctlW:    proto.NewWriter(ctl2),
		pending: map[uint64]ctlPending{},
		ctlDone: make(chan struct{}),
		log:     host.NewSessionLogger(lf),
		opt: Options{
			CheckpointFreezeMaxMS: 200,
		},
	}
	s2.wg.Add(1)
	go s2.ctlReadLoop()

	if _, _, _, ferr := s2.acquireMicroVMFreeze(context.Background(), 200, time.Second, nil); ferr == nil {
		t.Fatal("acquireMicroVMFreeze accepted reply whose granted lease had already expired")
	}
	if thaws2.Load() == 0 {
		t.Fatal("acquireMicroVMFreeze did not thaw best-effort after rejecting expired lease reply")
	}

	// Fork renewal failure must cancel copyCtx (interrupting OwnAccount copies that do not call onProgress)
	// and must stop before starting a second child.
	supPipe3, guestPipe3 := net.Pipe()
	supLink3 := link.New(supPipe3, link.Supervisor, link.Options{})
	guestLink3 := link.New(guestPipe3, link.Guest, link.Options{})
	t.Cleanup(func() {
		_ = supLink3.Close()
		_ = guestLink3.Close()
	})
	var freezes3 atomic.Int32
	go func() {
		st, err := guestLink3.Accept(context.Background())
		if err != nil {
			return
		}
		defer st.Close()
		rd := bufio.NewReader(st)
		w := proto.NewWriter(st)
		for {
			f, err := proto.Read(rd)
			if err != nil {
				return
			}
			var req proto.Request
			if json.Unmarshal(f.Payload, &req) != nil {
				continue
			}
			switch req.Op {
			case "freeze":
				if freezes3.Add(1) == 1 {
					res, _ := json.Marshal(guest.FreezeResp{Frozen: true, MaxMS: 40})
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
				} else {
					_ = w.WriteJSON(proto.TResponse, proto.Response{
						ID:    req.ID,
						Error: &proto.Error{Code: "freeze_expired", Message: "watchdog thawed"},
					})
				}
			case "thaw":
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true})
			}
		}
	}()
	ctl3, err := supLink3.Open(context.Background(), link.KindCtl, nil)
	if err != nil {
		t.Fatal(err)
	}
	s3 := &Supervisor{
		id:      id,
		m:       m,
		link:    supLink3,
		ctl:     ctl3,
		ctlW:    proto.NewWriter(ctl3),
		pending: map[uint64]ctlPending{},
		ctlDone: make(chan struct{}),
		log:     host.NewSessionLogger(lf),
		opt:     Options{ForkFreezeMaxMS: 40},
	}
	s3.wg.Add(1)
	go s3.ctlReadLoop()

	copyCtx, copyCancel := context.WithCancel(context.Background())
	defer copyCancel()
	thaw3, _, renewStop3, renewErr3, perr3 := s3.freezeForFork(copyCtx, copyCancel, chv.DriverName)
	if perr3 != nil {
		t.Fatalf("freezeForFork: %v", perr3)
	}
	defer thaw3()
	var childCalls atomic.Int32
	_, cerr3 := copyForkChildren(copyCtx, func(_ *host.Manifest, _ string, _ func() error) error {
		childCalls.Add(1)
		<-copyCtx.Done()
		return copyCtx.Err()
	}, m, []string{"chld2345", "chld6789"}, true, nil, renewErr3)
	renewStop3()
	if cerr3 == nil || renewErr3() == nil {
		t.Fatalf("expected fork copy cancellation on renewal failure, got cerr=%v renewErr=%v", cerr3, renewErr3())
	}
	if childCalls.Load() != 1 {
		t.Fatalf("copyForkChildren started %d children after renewal failure, want 1", childCalls.Load())
	}
}
