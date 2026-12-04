package host

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/supply/launch"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/wall"
)

func freeTestLauncherSlots() []LauncherSlotInfo {
	slots := make([]LauncherSlotInfo, launch.SlotCount)
	for i := range slots {
		slots[i] = LauncherSlotInfo{Slot: launch.SlotAccountName(i + 1), Index: i + 1}
	}
	return slots
}

func TestSlotAdmissionRefusesSeventeenthWithNoRoom(t *testing.T) {
	setupAdmitTestEnv(t, 64<<30, []wall.Probe{{Driver: "chv", Level: wall.MicroVM, OK: true}})

	// Build 16 busy slots.
	busySlots := make([]LauncherSlotInfo, launch.SlotCount)
	for i := range busySlots {
		busySlots[i] = LauncherSlotInfo{
			Slot:    launch.SlotAccountName(i),
			Index:   i,
			InUse:   true,
			Session: "sess0000",
		}
	}

	restore := SetSeparateAccountsForTest(true, func(_ context.Context, reqLine []byte, _ io.Reader) (LauncherResp, error) {
		var hdr struct {
			Op string `json:"op"`
		}
		if err := json.Unmarshal(reqLine, &hdr); err != nil {
			t.Fatalf("bad request JSON: %v", err)
		}
		if hdr.Op != "slots" {
			t.Fatalf("unexpected op %q during admission", hdr.Op)
		}
		return LauncherResp{OK: true, Slots: busySlots}, nil
	})
	t.Cleanup(restore)

	m := &Manifest{
		Schema:   1,
		ID:       "abcd2345",
		Name:     "box17",
		HostName: "slotbox",
		Limits:   Limits{MemoryMax: 2 << 30, CPUs: 2},
		Wall:     &WallRecord{Level: api.LevelMicroVM, Driver: "chv", OwnAccount: true},
	}

	err := checkSlotAdmission(m)
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != api.CodeNoRoom {
		t.Fatalf("checkSlotAdmission(16 busy) = %v, want proto.Error(no_room)", err)
	}
	if !strings.Contains(pe.Message, "slotbox has no free slot: 16 sandboxes run under accounts of their own") {
		t.Errorf("message = %q", pe.Message)
	}
	if !strings.Contains(pe.Hint, "List sessions with `"+brand.Name+" ls slotbox` and stop one.") {
		t.Errorf("hint = %q", pe.Hint)
	}

	// Free one slot -> admission passes.
	busySlots[15].InUse = false
	busySlots[15].Session = ""
	if err := checkSlotAdmission(m); err != nil {
		t.Fatalf("checkSlotAdmission(15 busy, 1 free) = %v, want nil", err)
	}

	// Quarantined slot does not count as free.
	busySlots[15].Quarantined = true
	if err := checkSlotAdmission(m); !errors.As(err, &pe) || pe.Code != api.CodeNoRoom {
		t.Fatalf("checkSlotAdmission(15 busy, 1 quarantined) = %v, want no_room", err)
	}

	// A microVM without OwnAccount does not consume a launcher slot and passes admission.
	nonSlot := &Manifest{
		Schema:   1,
		ID:       "nosl2345",
		Name:     "non-slot",
		HostName: "slotbox",
		Wall:     &WallRecord{Level: api.LevelMicroVM, Driver: "chv", OwnAccount: false},
	}
	if err := checkSlotAdmission(nonSlot); err != nil {
		t.Fatalf("checkSlotAdmission(OwnAccount=false) = %v, want nil", err)
	}

	// Off by default: when SeparateAccounts is false, launcher is not called.
	called := false
	restoreOff := SetSeparateAccountsForTest(false, func(_ context.Context, _ []byte, _ io.Reader) (LauncherResp, error) {
		called = true
		return LauncherResp{OK: true}, nil
	})
	t.Cleanup(restoreOff)
	if err := checkSlotAdmission(m); err != nil {
		t.Fatalf("checkSlotAdmission(inactive) = %v, want nil", err)
	}
	if called {
		t.Error("checkSlotAdmission invoked launcher when SeparateAccounts is false")
	}
}

func TestLauncherStartMapsNoRoomAndRefusedErrors(t *testing.T) {
	t.Run("no_room", func(t *testing.T) {
		restore := SetSeparateAccountsForTest(true, func(_ context.Context, _ []byte, _ io.Reader) (LauncherResp, error) {
			return LauncherResp{OK: false, Code: api.CodeNoRoom, Error: "all 16 slots busy"}, nil
		})
		t.Cleanup(restore)

		_, err := LauncherStart(context.Background(), LauncherStartReq{Session: "aaaa1111", Driver: "chv"}, "slotbox")
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != api.CodeNoRoom {
			t.Fatalf("err = %v, want proto.Error(no_room)", err)
		}
		if !strings.Contains(pe.Message, "slotbox has no free slot: 16 sandboxes run under accounts of their own") {
			t.Errorf("message = %q", pe.Message)
		}
		if !strings.Contains(pe.Hint, "List sessions with `"+brand.Name+" ls slotbox` and stop one.") {
			t.Errorf("hint = %q", pe.Hint)
		}
	})

	t.Run("launcher_refused", func(t *testing.T) {
		restore := SetSeparateAccountsForTest(true, func(_ context.Context, _ []byte, _ io.Reader) (LauncherResp, error) {
			return LauncherResp{OK: false, Code: api.CodeLauncherRefused, Error: "slot has lingering processes"}, nil
		})
		t.Cleanup(restore)

		_, err := LauncherStart(context.Background(), LauncherStartReq{Session: "aaaa1111", Driver: "chv"}, "slotbox")
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != api.CodeLauncherRefused {
			t.Fatalf("err = %v, want proto.Error(launcher_refused)", err)
		}
		if !strings.Contains(pe.Message, "the slot launcher on slotbox refused the start: slot has lingering processes") {
			t.Errorf("message = %q", pe.Message)
		}
		if !strings.Contains(pe.Hint, brand.Name+" host doctor slotbox") {
			t.Errorf("hint = %q", pe.Hint)
		}
	})

	t.Run("quotes_host_arg_in_hints", func(t *testing.T) {
		restore := SetSeparateAccountsForTest(true, func(_ context.Context, _ []byte, _ io.Reader) (LauncherResp, error) {
			return LauncherResp{OK: false, Code: api.CodeNoRoom, Error: "busy"}, nil
		})
		t.Cleanup(restore)

		_, err := LauncherStart(context.Background(), LauncherStartReq{Session: "aaaa1111", Driver: "chv"}, "my box")
		var pe *proto.Error
		if !errors.As(err, &pe) || !strings.Contains(pe.Hint, "`"+brand.Name+" ls 'my box'`") {
			t.Fatalf("hint = %v, want shell-quoted host arg", err)
		}
	})
}

func TestForkRewindAndDeleteUseLauncherForOwnAccount(t *testing.T) {
	setupAdmitTestEnv(t, 64<<30, []wall.Probe{{Driver: "chv", Level: wall.MicroVM, OK: true}})

	var ops []string
	var copyPairs []string
	var destroyed []string
	restore := SetSeparateAccountsForTest(true, func(_ context.Context, reqLine []byte, _ io.Reader) (LauncherResp, error) {
		var req struct {
			Op      string `json:"op"`
			Session string `json:"session"`
			From    string `json:"from"`
			To      string `json:"to"`
		}
		if err := json.Unmarshal(reqLine, &req); err != nil {
			t.Fatalf("unmarshal req: %v", err)
		}
		ops = append(ops, req.Op)
		switch req.Op {
		case "copy":
			copyPairs = append(copyPairs, req.From+"->"+req.To)
		case "destroy":
			destroyed = append(destroyed, req.Session)
		}
		return LauncherResp{OK: true}, nil
	})
	t.Cleanup(restore)

	// 1. Fork manifest clears Slot while preserving OwnAccount, and CopyForkSessionData
	// routes the microVM disk clone through LauncherCopy.
	now := time.Now().UTC()
	parent := &Manifest{
		Schema:    1,
		ID:        "abcd2345",
		Name:      "parent",
		CreatedAt: now,
		UpdatedAt: now,
		HostName:  "slotbox",
		Status:    Status{State: StateStopped, Since: now},
		Wall: &WallRecord{
			Level:      api.LevelMicroVM,
			Driver:     "chv",
			OwnAccount: true,
			Slot:       launch.SlotAccountName(2),
		},
		Agent: AgentInfo{Kind: "claude"},
	}
	child, err := cloneManifestForFork(parent, "efgh4567", "child", []string{"claude"}, "test", now)
	if err != nil {
		t.Fatalf("cloneManifestForFork: %v", err)
	}
	if child.Wall == nil || !child.Wall.OwnAccount || child.Wall.Slot != "" {
		t.Fatalf("cloneManifestForFork Wall = %+v, want OwnAccount=true Slot=''", child.Wall)
	}
	if err := CopyForkSessionData(parent, child.ID, nil); err != nil {
		t.Fatalf("CopyForkSessionData: %v", err)
	}
	if !slices.Equal(copyPairs, []string{"abcd2345->efgh4567"}) {
		t.Fatalf("fork copyPairs = %v, want [abcd2345->efgh4567]", copyPairs)
	}

	// 2. Checkpoint save & restore helpers route through LauncherCopy for OwnAccount.
	copyPairs = nil
	if err := os.MkdirAll(paths.SessionDir(parent.ID), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := parent.Save(); err != nil {
		t.Fatal(err)
	}
	preName, err := savePreRewindCheckpoint(parent, nil)
	if err != nil {
		t.Fatalf("savePreRewindCheckpoint: %v", err)
	}
	if err := restoreCheckpointDisk(parent, "20261130T120000.000Z", filepath.Join(paths.CheckpointsDir(parent.ID), "20261130T120000.000Z.disk")); err != nil {
		t.Fatalf("restoreCheckpointDisk: %v", err)
	}
	wantRewindCopies := []string{
		"abcd2345->abcd2345/checkpoints/" + preName,
		"abcd2345/checkpoints/20261130T120000.000Z->abcd2345",
	}
	if !slices.Equal(copyPairs, wantRewindCopies) {
		t.Fatalf("rewind copyPairs = %v, want %v", copyPairs, wantRewindCopies)
	}

	// 3. Delete calls LauncherDestroy for OwnAccount sessions.
	res, err := Delete(parent.ID)
	if err != nil || !res.Deleted {
		t.Fatalf("Delete(%s) = (%+v, %v)", parent.ID, res, err)
	}
	if !slices.Equal(destroyed, []string{"abcd2345"}) {
		t.Fatalf("destroyed = %v, want [abcd2345]", destroyed)
	}
}

func TestSeparateAccountsCheckpointPruneAndSeededDiskImport(t *testing.T) {
	setupAdmitTestEnv(t, 64<<30, []wall.Probe{{Driver: "chv", Level: wall.MicroVM, OK: true}})

	fakeVMs := filepath.Join(t.TempDir(), "vms")
	if err := os.MkdirAll(fakeVMs, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(SetSlotVMsDirForTest(fakeVMs))

	const id = "seed2345"
	cpStateDir := paths.CheckpointsDir(id)
	cpSlotDir := filepath.Join(fakeVMs, id, "checkpoints")
	if err := os.MkdirAll(cpStateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cpSlotDir, 0o770); err != nil {
		t.Fatal(err)
	}

	cpNames := []string{
		"20261130T100000.000Z",
		"20261130T110000.000Z",
		"20261130T120000.000Z",
	}
	for _, name := range cpNames {
		if err := WriteCheckpointRecord(CheckpointJSONPath(id, name), CheckpointRecord{Name: name}); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(SlotCheckpointDiskPath(id, name), []byte("cp-"+name), 0o660); err != nil {
			t.Fatal(err)
		}
	}

	if err := PruneSessionCheckpoints(id, 1, cpNames[2], true); err != nil {
		t.Fatalf("PruneSessionCheckpoints: %v", err)
	}
	for _, dropped := range cpNames[:2] {
		if _, err := os.Stat(CheckpointJSONPath(id, dropped)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("old checkpoint json %s not pruned: %v", dropped, err)
		}
		if _, err := os.Stat(SlotCheckpointDiskPath(id, dropped)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("old slot checkpoint disk %s not pruned: %v", dropped, err)
		}
	}
	if _, err := os.Stat(SlotCheckpointDiskPath(id, cpNames[2])); err != nil {
		t.Errorf("newest slot checkpoint disk missing after prune: %v", err)
	}

	// Seeded microVM disk with OwnAccount=true is imported into vms/<id>/session.disk
	// via LauncherPrepare and the local staging disk is removed.
	var prepared []string
	restore := SetSeparateAccountsForTest(true, func(_ context.Context, reqLine []byte, _ io.Reader) (LauncherResp, error) {
		var req struct {
			Op      string `json:"op"`
			Session string `json:"session"`
		}
		if err := json.Unmarshal(reqLine, &req); err != nil {
			t.Fatalf("unmarshal req: %v", err)
		}
		if req.Op != "prepare" {
			t.Fatalf("unexpected launcher op %q during seed", req.Op)
		}
		prepared = append(prepared, req.Session)
		dir := filepath.Join(fakeVMs, req.Session)
		if err := os.MkdirAll(dir, 0o770); err != nil {
			return LauncherResp{}, err
		}
		return LauncherResp{OK: true, VMsDir: dir}, nil
	})
	t.Cleanup(restore)

	wantDisk := []byte("seeded-workspace-ext4-image-bytes")
	oldEnsure := ensureMicroVMDiskFromDir
	ensureMicroVMDiskFromDir = func(_ context.Context, diskPath string, _ int64, sourceDir string) error {
		if _, err := os.Stat(filepath.Join(sourceDir, "work", "hello.txt")); err != nil {
			return err
		}
		return os.WriteFile(diskPath, wantDisk, 0o600)
	}
	t.Cleanup(func() { ensureMicroVMDiskFromDir = oldEnsure })

	stageDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(stageDir, "ws"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "ws", "hello.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}

	m := &Manifest{
		Schema: 1,
		ID:     "wsed2345",
		Name:   "seeded-slot",
		Cwd:    "/work",
		Limits: Limits{DiskMax: 1 << 30},
		Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: "chv", OwnAccount: true, WorkspaceGuest: "/work"},
	}
	if err := seedMicroVMDisk(m, stageDir, nil, &api.WorkspaceCopySpec{StageRel: "ws"}, nil); err != nil {
		t.Fatalf("seedMicroVMDisk(OwnAccount): %v", err)
	}
	if !slices.Equal(prepared, []string{m.ID}) {
		t.Fatalf("prepared = %v, want [%s]", prepared, m.ID)
	}
	got, err := os.ReadFile(SlotSessionDiskPath(m.ID))
	if err != nil {
		t.Fatalf("read SlotSessionDiskPath: %v", err)
	}
	if string(got) != string(wantDisk) {
		t.Fatalf("slot session.disk = %q, want %q", string(got), string(wantDisk))
	}
	if _, err := os.Stat(paths.SessionDisk(m.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("local staging disk.img still exists after import: %v", err)
	}

	// Cancelling ctx right as LauncherPrepare finishes aborts ImportSeededSlotDisk
	// without publishing session.disk, leaving temp files behind, or deleting disk.img.
	const cancelID = "cncl2345"
	if err := paths.EnsurePrivateDir(paths.SessionDir(cancelID)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.SessionDisk(cancelID), []byte("keep-on-cancel"), 0o600); err != nil {
		t.Fatal(err)
	}
	cancelCtx, cancelImport := context.WithCancel(context.Background())
	restoreCancel := SetSeparateAccountsForTest(true, func(_ context.Context, reqLine []byte, _ io.Reader) (LauncherResp, error) {
		var req struct {
			Op      string `json:"op"`
			Session string `json:"session"`
		}
		if err := json.Unmarshal(reqLine, &req); err != nil {
			t.Fatalf("unmarshal req: %v", err)
		}
		dir := filepath.Join(fakeVMs, req.Session)
		if err := os.MkdirAll(dir, 0o770); err != nil {
			return LauncherResp{}, err
		}
		cancelImport()
		return LauncherResp{OK: true, VMsDir: dir}, nil
	})
	t.Cleanup(restoreCancel)

	if err := ImportSeededSlotDisk(cancelCtx, cancelID); !errors.Is(err, context.Canceled) {
		t.Fatalf("ImportSeededSlotDisk(canceled) = %v, want context.Canceled", err)
	}
	if _, err := os.Stat(SlotSessionDiskPath(cancelID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("canceled ImportSeededSlotDisk published session.disk: %v", err)
	}
	if _, err := os.Stat(filepath.Join(fakeVMs, cancelID, ".session.disk.seed.tmp")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("canceled ImportSeededSlotDisk left temp file: %v", err)
	}
	if gotSrc, err := os.ReadFile(paths.SessionDisk(cancelID)); err != nil || string(gotSrc) != "keep-on-cancel" {
		t.Fatalf("canceled ImportSeededSlotDisk damaged source disk: got=%q err=%v", string(gotSrc), err)
	}
}

func TestHost2CheckSlotAdmissionCountsStartingMicroVMs(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	// 15 slots in use, 1 free slot.
	slots := make([]LauncherSlotInfo, launch.SlotCount)
	for i := range slots {
		slots[i] = LauncherSlotInfo{
			Slot:  launch.SlotAccountName(i + 1),
			Index: i + 1,
			InUse: i < 15,
		}
		if i < 15 {
			slots[i].Session = "live2345"
		}
	}
	restore := SetSeparateAccountsForTest(true, func(_ context.Context, _ []byte, _ io.Reader) (LauncherResp, error) {
		return LauncherResp{OK: true, Slots: slots}, nil
	})
	defer restore()

	now := time.Now().UTC()
	// One admitted StateStarting separate-account microVM holds the 16th slot.
	starting := &Manifest{
		Schema:    1,
		ID:        "strt2345",
		Name:      "starting-vm",
		UpdatedAt: now,
		Run:       Runtime{BootID: BootID()},
		Status:    Status{State: StateStarting, Since: now},
		Wall:      &WallRecord{Level: api.LevelMicroVM, Driver: "chv", OwnAccount: true},
	}
	if err := starting.Save(); err != nil {
		t.Fatal(err)
	}

	cand := &Manifest{
		ID:       "cand2345",
		Name:     "candidate",
		HostName: "box",
		Wall:     &WallRecord{Level: api.LevelMicroVM, Driver: "chv", OwnAccount: true},
	}
	var pe *proto.Error
	err := checkSlotAdmission(cand)
	if !errors.As(err, &pe) || pe.Code != api.CodeNoRoom {
		t.Fatalf("checkSlotAdmission with 15 live + 1 starting = %v, want proto.Error(no_room)", err)
	}

	// Re-checking the same starting session (excludeID = starting.ID) must succeed.
	if err := checkSlotAdmission(starting); err != nil {
		t.Fatalf("checkSlotAdmission for existing starting session itself = %v, want nil", err)
	}

	// If that session already moved into a live slot, it must not be double-counted.
	slots[0].Session = starting.ID
	if err := checkSlotAdmission(cand); err != nil {
		t.Fatalf("checkSlotAdmission when starting session is already in live slots = %v, want nil", err)
	}
}
