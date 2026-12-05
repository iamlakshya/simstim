package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
)

func TestCheckDiskEnforcesDiskMaxOnOwnAccountSlotDisk(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("slot disk allocation check runs on Linux")
	}
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())

	fakeVMs := filepath.Join(t.TempDir(), "vms")
	t.Cleanup(host.SetSlotVMsDirForTest(fakeVMs))

	const id = "dmax2345"
	if err := os.MkdirAll(paths.SessionDir(id), 0o700); err != nil {
		t.Fatal(err)
	}
	slotDisk := host.SlotSessionDiskPath(id)
	if err := os.MkdirAll(filepath.Dir(slotDisk), 0o770); err != nil {
		t.Fatal(err)
	}
	// Write 64 KiB of real allocated data (above 16 KiB disk_max) at
	// vms/<id>/session.disk while paths.SessionDisk(id) does not exist.
	payload := make([]byte, 64<<10)
	for i := range payload {
		payload[i] = 0x5a
	}
	if err := os.WriteFile(slotDisk, payload, 0o660); err != nil {
		t.Fatal(err)
	}

	audit, err := openAuditLog(paths.AuditLog(id))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()

	s := &Supervisor{
		id:     id,
		log:    slog.New(slog.DiscardHandler),
		audit:  audit,
		stopCh: make(chan stopRequest, 1),
		m: &host.Manifest{
			ID:     id,
			Limits: host.Limits{DiskMax: 16 << 10},
			Wall:   &host.WallRecord{Level: api.LevelMicroVM, Driver: "chv", OwnAccount: true},
		},
		opt: Options{
			DiskCheckInterval: time.Millisecond,
			DiskUsageFunc:     func(string) (int64, int64, bool) { return 50 << 30, 100 << 30, true },
		},
	}

	s.checkDisk(time.Now())

	select {
	case req := <-s.stopCh:
		if req.kind != stopKindDiskFull || !strings.Contains(req.reason, "disk_full") {
			t.Fatalf("checkDisk(OwnAccount) stopReq = %+v, want stopKindDiskFull", req)
		}
	default:
		t.Fatal("checkDisk(OwnAccount) did not trigger disk_full stop for oversized slot session.disk")
	}
}

func TestOwnAccountCheckpointCloneReturnsSlotDiskForRollback(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	fakeVMs := filepath.Join(t.TempDir(), "vms")
	t.Cleanup(host.SetSlotVMsDirForTest(fakeVMs))

	const id = "cprb2345"
	const cpName = "20261130T150000.000Z"

	restore := host.SetSeparateAccountsForTest(true, func(_ context.Context, reqLine []byte, _ io.Reader) (host.LauncherResp, error) {
		var req struct {
			Op   string `json:"op"`
			From string `json:"from"`
			To   string `json:"to"`
		}
		if err := json.Unmarshal(reqLine, &req); err != nil {
			return host.LauncherResp{}, err
		}
		if req.Op != "copy" || req.To != id+"/checkpoints/"+cpName {
			return host.LauncherResp{}, errors.New("unexpected launcher copy request")
		}
		dst := host.SlotCheckpointDiskPath(id, cpName)
		if err := os.MkdirAll(filepath.Dir(dst), 0o770); err != nil {
			return host.LauncherResp{}, err
		}
		if err := os.WriteFile(dst, []byte("slot-cp-disk"), 0o660); err != nil {
			return host.LauncherResp{}, err
		}
		return host.LauncherResp{OK: true}, nil
	})
	t.Cleanup(restore)

	s := &Supervisor{
		id:  id,
		log: slog.New(slog.DiscardHandler),
		m: &host.Manifest{
			ID:   id,
			Wall: &host.WallRecord{Level: api.LevelMicroVM, Driver: "chv", OwnAccount: true},
		},
	}

	finalDisk, ok := s.cloneCheckpointDisk(context.Background(), paths.SessionDir(id), paths.CheckpointsDir(id), paths.SessionDisk(id), cpName, true)
	wantDisk := host.SlotCheckpointDiskPath(id, cpName)
	if !ok || finalDisk != wantDisk {
		t.Fatalf("cloneCheckpointDisk(ownAccount) = (%q, %v), want (%q, true)", finalDisk, ok, wantDisk)
	}
	if _, err := os.Stat(finalDisk); err != nil {
		t.Fatalf("slot checkpoint disk not created: %v", err)
	}
}

func TestHasCheckpointDiskRoomChecksSlotDirForOwnAccount(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	fakeVMs := filepath.Join(t.TempDir(), "vms")
	t.Cleanup(host.SetSlotVMsDirForTest(fakeVMs))

	const id = "cpdr2345"
	sessDir := paths.SessionDir(id)
	if err := os.MkdirAll(sessDir, 0o700); err != nil {
		t.Fatal(err)
	}
	slotDir := filepath.Dir(host.SlotSessionDiskPath(id))
	if err := os.MkdirAll(slotDir, 0o770); err != nil {
		t.Fatal(err)
	}

	m := &host.Manifest{
		Schema: 1,
		ID:     id,
		Wall:   &host.WallRecord{Level: api.LevelMicroVM, Driver: "chv", OwnAccount: true},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	s := &Supervisor{
		id:  id,
		log: slog.New(slog.DiscardHandler),
		m:   m,
		opt: Options{
			DiskUsageFunc: func(dir string) (int64, int64, bool) {
				if dir == slotDir {
					return 1 << 20, 100 << 30, true // slot filesystem low on space
				}
				return 50 << 30, 100 << 30, true // $HOME filesystem has plenty of room
			},
		},
	}

	if s.hasCheckpointDiskRoom(sessDir, 10<<20) {
		t.Fatal("hasCheckpointDiskRoom(OwnAccount) = true despite low space on slotDir")
	}
	if s.m.Wall.CheckpointsPaused != "low disk" {
		t.Fatalf("CheckpointsPaused = %q, want %q", s.m.Wall.CheckpointsPaused, "low disk")
	}
}
