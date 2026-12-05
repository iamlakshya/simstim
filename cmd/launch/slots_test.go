package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/supply/launch"
)

type testLaunchEnv struct {
	baseDir string
	ops     *fakeRuntimeOps
	now     time.Time
}

func newTestLaunchEnv(t *testing.T) *testLaunchEnv {
	t.Helper()
	base := t.TempDir()
	for _, rel := range []string{"store/sha256", "store/incoming", "slots", "sessions", "vms"} {
		if err := os.MkdirAll(filepath.Join(base, rel), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return &testLaunchEnv{
		baseDir: base,
		ops:     newFakeRuntimeOps(),
		now:     time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC),
	}
}

func (e *testLaunchEnv) cfg(uid, gid int) Config {
	return Config{
		CurrentVersion: "0.6.0",
		Arch:           "amd64",
		BaseDir:        e.baseDir,
		SlotCount:      launch.SlotCount,
		SlotPrefix:     "test-s",
		CallerUID:      uid,
		CallerGID:      gid,
		PruneGrace:     time.Hour,
		Now:            func() time.Time { return e.now },
		Ops:            e.ops,
	}
}

func (e *testLaunchEnv) call(t *testing.T, uid, gid int, req any, payload []byte) (int, response) {
	t.Helper()
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var in bytes.Buffer
	in.Write(raw)
	in.WriteByte('\n')
	if len(payload) > 0 {
		in.Write(payload)
	}
	var out bytes.Buffer
	code := runMain(e.cfg(uid, gid), nil, &in, &out)
	var resp response
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &resp); err != nil {
		t.Fatalf("decode launcher response %q: %v", out.String(), err)
	}
	return code, resp
}

type fakeRuntimeOps struct {
	real runtimeOps

	mu            sync.Mutex
	nextPID       int
	bootID        string
	leases        map[int]*slotLease // slot index -> held lease simulating live bwrap init
	cgroups       map[string]uint64
	nextCgIno     uint64
	vacancyFail   map[string]string
	killFail      map[string]string
	removeCgFail  map[string]error
	ensureCgErr   error
	dirFSyncErr   error
	onCloneOrCopy func(ctx context.Context, src, dst *os.File, wantSize, maxBytes int64) error
	onStartVMM    func(vmmLaunchParams) error
	startedParams []vmmLaunchParams
}

func newFakeRuntimeOps() *fakeRuntimeOps {
	return &fakeRuntimeOps{
		real:         defaultRuntimeOps(),
		nextPID:      40000,
		bootID:       "boot-test-1",
		leases:       map[int]*slotLease{},
		cgroups:      map[string]uint64{},
		nextCgIno:    9000,
		vacancyFail:  map[string]string{},
		killFail:     map[string]string{},
		removeCgFail: map[string]error{},
	}
}

func (f *fakeRuntimeOps) closeAllLeases() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for idx, l := range f.leases {
		l.release()
		delete(f.leases, idx)
	}
}

func (f *fakeRuntimeOps) Flock(file *os.File, exclusive, nonBlocking bool) error {
	return f.real.Flock(file, exclusive, nonBlocking)
}
func (f *fakeRuntimeOps) Unlock(file *os.File) error { return f.real.Unlock(file) }
func (f *fakeRuntimeOps) FileDevIno(fi os.FileInfo) (uint64, uint64, bool) {
	return f.real.FileDevIno(fi)
}
func (f *fakeRuntimeOps) StatDevIno(p string) (uint64, uint64, bool) { return f.real.StatDevIno(p) }
func (f *fakeRuntimeOps) LookupSlot(name string) (slotAccount, error) {
	var idx int
	if _, err := fmt.Sscanf(name, "test-s%02d", &idx); err != nil {
		return slotAccount{}, fmt.Errorf("unknown slot %s", name)
	}
	return slotAccount{Name: name, UID: 60000 + idx, GID: 60000 + idx}, nil
}
func (f *fakeRuntimeOps) BootID() string { return f.bootID }
func (f *fakeRuntimeOps) EnsureSubCgroup(slotName, sessionID string) (string, uint64, uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ensureCgErr != nil {
		return "", 0, 0, f.ensureCgErr
	}
	f.nextCgIno++
	p := "/fake/cgroup/" + slotName + "-" + sessionID
	f.cgroups[p] = f.nextCgIno
	return p, 1, f.nextCgIno, nil
}
func (f *fakeRuntimeOps) CheckCgroupVacancy(cgroupPath string, _, wantIno uint64) (bool, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if reason, bad := f.vacancyFail[cgroupPath]; bad {
		return false, reason
	}
	gotIno, ok := f.cgroups[cgroupPath]
	if !ok {
		return false, "previous slot cgroup is missing"
	}
	if wantIno != 0 && gotIno != wantIno {
		return false, "previous slot cgroup inode changed"
	}
	return true, ""
}
func (f *fakeRuntimeOps) RemoveCgroup(cgroupPath string, _, _ uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.removeCgFail[cgroupPath]; err != nil {
		return err
	}
	delete(f.cgroups, cgroupPath)
	return nil
}
func (f *fakeRuntimeOps) KillSlotProcesses(slotName string, _, _ int, _ string, _, _ uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if reason, bad := f.killFail[slotName]; bad {
		return errors.New(reason)
	}
	for idx, l := range f.leases {
		if l.acct.Name == slotName {
			l.release()
			delete(f.leases, idx)
		}
	}
	return nil
}
func (f *fakeRuntimeOps) StartJailedVMM(params vmmLaunchParams, lease *slotLease) (int, error) {
	f.mu.Lock()
	hook := f.onStartVMM
	f.mu.Unlock()
	if hook != nil {
		if err := hook(params); err != nil {
			return 0, err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextPID++
	f.leases[lease.index] = lease
	f.startedParams = append(f.startedParams, params)
	return f.nextPID, nil
}
func (f *fakeRuntimeOps) ChownFile(*os.File, int, int) error { return nil }
func (f *fakeRuntimeOps) CloneOrCopy(ctx context.Context, src, dst *os.File, wantSize, maxBytes int64) error {
	f.mu.Lock()
	hook := f.onCloneOrCopy
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, src, dst, wantSize, maxBytes)
	}
	return sparseCopy(ctx, src, dst, wantSize, maxBytes)
}
func (f *fakeRuntimeOps) EnsureDisk(sessRoot *os.Root, _ string, _ int64, _, _ int) error {
	return sessRoot.WriteFile("session.disk", []byte("initial-session-disk-bytes"), 0o660)
}
func (f *fakeRuntimeOps) DirFSync(*os.Root) error {
	f.mu.Lock()
	err := f.dirFSyncErr
	f.mu.Unlock()
	return err
}

func seedFiveStoreAssets(t *testing.T, env *testLaunchEnv) (vmm, kernel, tools, img, agents string) {
	t.Helper()
	store := func(payload []byte) string {
		sum := shaHex(payload)
		code, resp := env.call(t, 1000, 1000, storeRequest{Op: opStore, SHA256: sum, Size: int64(len(payload))}, payload)
		if code != 0 || !resp.OK || resp.SHA256 != sum {
			t.Fatalf("store(%s) = code %d resp %+v", sum[:8], code, resp)
		}
		return sum
	}
	vmm = store([]byte("\x7fELFfake-vmm-binary"))
	kernel = store([]byte("fake-vmlinux"))
	tools = store([]byte("fake-tools-erofs"))
	img = store([]byte("fake-rootfs-ext4"))
	agents = store([]byte("fake-agents-erofs"))
	return vmm, kernel, tools, img, agents
}

func makeStartReq(sess, driver, vmm, kernel, tools, img, agents string) startRequest {
	return startRequest{
		Op:              opStart,
		Session:         sess,
		Driver:          driver,
		VMM:             vmm,
		Kernel:          kernel,
		Tools:           tools,
		Image:           img,
		Agents:          agents,
		ToolsRootHash:   strings.Repeat("1", 64),
		ToolsDataBlocks: 10,
		ImageRootHash:   strings.Repeat("2", 64),
		ImageDataBlocks: 20,
		CPUs:            2,
		MemoryMiB:       1024,
		DiskMaxGiB:      10,
	}
}

func TestStoreAndPruneOps(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("slot launcher ops test runs on Linux")
	}
	env := newTestLaunchEnv(t)
	defer env.ops.closeAllLeases()

	// ELF binary gets 0555; data file gets 0444.
	vmmBytes := []byte("\x7fELFfake-vmm")
	vmmSHA := shaHex(vmmBytes)
	code, resp := env.call(t, 1000, 1000, storeRequest{Op: opStore, SHA256: vmmSHA, Size: int64(len(vmmBytes))}, vmmBytes)
	if code != 0 || !resp.OK {
		t.Fatalf("store vmm failed: %+v", resp)
	}
	fi, err := os.Stat(filepath.Join(env.baseDir, "store", "sha256", vmmSHA))
	if err != nil || fi.Mode().Perm() != 0o555 {
		t.Fatalf("vmm mode = %o (err=%v), want 0555", fi.Mode().Perm(), err)
	}

	dataBytes := []byte("kernel-image-data")
	dataSHA := shaHex(dataBytes)
	code, resp = env.call(t, 1000, 1000, storeRequest{Op: opStore, SHA256: dataSHA, Size: int64(len(dataBytes))}, dataBytes)
	if code != 0 || !resp.OK {
		t.Fatalf("store data failed: %+v", resp)
	}
	fi, err = os.Stat(filepath.Join(env.baseDir, "store", "sha256", dataSHA))
	if err != nil || fi.Mode().Perm() != 0o444 {
		t.Fatalf("data mode = %o (err=%v), want 0444", fi.Mode().Perm(), err)
	}

	// Refusal paths leave incoming/ clean and store unchanged.
	badSHA := strings.Repeat("f", 64)
	if c, r := env.call(t, 1000, 1000, storeRequest{Op: opStore, SHA256: badSHA, Size: 5}, []byte("hello")); c != 1 || r.OK {
		t.Fatalf("digest mismatch accepted: %+v", r)
	}
	if c, r := env.call(t, 1000, 1000, storeRequest{Op: opStore, SHA256: badSHA, Size: 10}, []byte("short")); c != 1 || r.OK {
		t.Fatalf("truncated store accepted: %+v", r)
	}
	if c, r := env.call(t, 1000, 1000, storeRequest{Op: opStore, SHA256: badSHA, Size: 3}, []byte("extra-bytes")); c != 1 || r.OK {
		t.Fatalf("oversized store accepted: %+v", r)
	}
	if entries, _ := os.ReadDir(filepath.Join(env.baseDir, "store", "incoming")); len(entries) != 0 {
		t.Fatalf("failed store left staging files behind: %v", entries)
	}

	// Prune keeps files newer than 1 hour, keeps explicitly pinned digests, and
	// removes older unreferenced files.
	oldTime := env.now.Add(-2 * time.Hour)
	if err := os.Chtimes(filepath.Join(env.baseDir, "store", "sha256", vmmSHA), oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	// Keep dataSHA recent (< 1h), vmmSHA old (> 1h) but in keep list -> 0 removed.
	code, resp = env.call(t, 1000, 1000, pruneRequest{Op: opPrune, Keep: []string{vmmSHA}}, nil)
	if code != 0 || !resp.OK || resp.Removed != 0 {
		t.Fatalf("prune(keep vmmSHA) = %+v, want removed=0", resp)
	}
	// Now omit vmmSHA from keep -> vmmSHA removed, recent dataSHA kept.
	code, resp = env.call(t, 1000, 1000, pruneRequest{Op: opPrune, Keep: []string{}}, nil)
	if code != 0 || !resp.OK || resp.Removed != 1 {
		t.Fatalf("prune(empty keep) = %+v, want removed=1", resp)
	}
	if _, err := os.Stat(filepath.Join(env.baseDir, "store", "sha256", vmmSHA)); !os.IsNotExist(err) {
		t.Errorf("old unreferenced vmmSHA was not pruned")
	}
	if _, err := os.Stat(filepath.Join(env.baseDir, "store", "sha256", dataSHA)); err != nil {
		t.Errorf("recent dataSHA (<1h) was pruned: %v", err)
	}
}

func TestStart17SlotsReturnsNoRoomAndKillFreesSlot(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("slot launcher ops test runs on Linux")
	}
	env := newTestLaunchEnv(t)
	defer env.ops.closeAllLeases()

	vmm, kernel, tools, img, agents := seedFiveStoreAssets(t, env)

	seenSlots := map[string]bool{}
	ids := make([]string, 0, 17)
	// Valid session IDs use lowercase letters/digits excluding 0,1,8,9 (api.ValidSessionID).
	alphabet := []byte("abcdefghjkmnpqrstuvwxyz234567")
	for i := range 17 {
		ids = append(ids, fmt.Sprintf("s%c%c23456", alphabet[i], alphabet[i+1]))
	}

	for i := range 16 {
		code, resp := env.call(t, 1000, 1000, makeStartReq(ids[i], "chv", vmm, kernel, tools, img, agents), nil)
		if code != 0 || !resp.OK || resp.Slot == "" || resp.PID <= 0 {
			t.Fatalf("start #%d (%s) failed: code=%d resp=%+v", i, ids[i], code, resp)
		}
		if seenSlots[resp.Slot] {
			t.Fatalf("duplicate slot %q assigned to %s", resp.Slot, ids[i])
		}
		seenSlots[resp.Slot] = true
	}

	// 17th start MUST be refused with no_room without writing session or vm dir.
	code, resp := env.call(t, 1000, 1000, makeStartReq(ids[16], "chv", vmm, kernel, tools, img, agents), nil)
	if code != 1 || resp.OK || resp.Code != "no_room" {
		t.Fatalf("17th start = code %d resp %+v, want no_room refusal", code, resp)
	}
	if _, err := os.Stat(filepath.Join(env.baseDir, "sessions", ids[16]+".json")); !os.IsNotExist(err) {
		t.Errorf("refused 17th start left session record behind")
	}

	// op `slots` reports all 16 in use.
	code, sresp := env.call(t, 1000, 1000, slotsRequest{Op: opSlots}, nil)
	if code != 0 || !sresp.OK || len(sresp.Slots) != 16 {
		t.Fatalf("slots = %+v", sresp)
	}
	for _, sl := range sresp.Slots {
		if !sl.InUse {
			t.Errorf("slot %s reported not in use when 16 sandboxes are running", sl.Slot)
		}
	}

	// Kill session 0 -> frees slot -> 17th session now starts cleanly.
	code, resp = env.call(t, 1000, 1000, sessionRequest{Op: opKill, Session: ids[0]}, nil)
	if code != 0 || !resp.OK {
		t.Fatalf("kill(%s) failed: %+v", ids[0], resp)
	}
	code, resp = env.call(t, 1000, 1000, makeStartReq(ids[16], "chv", vmm, kernel, tools, img, agents), nil)
	if code != 0 || !resp.OK || resp.Slot != "test-s00" {
		t.Fatalf("17th start after kill = code %d resp %+v, want slot test-s00", code, resp)
	}
}

func TestSecondUserCannotTouchFirstUsersSessionOrStore(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("slot launcher ops test runs on Linux")
	}
	env := newTestLaunchEnv(t)
	defer env.ops.closeAllLeases()

	vmm, kernel, tools, img, agents := seedFiveStoreAssets(t, env)

	// User 1000 starts and stops session abcd2345.
	code, resp := env.call(t, 1000, 1000, makeStartReq("abcd2345", "chv", vmm, kernel, tools, img, agents), nil)
	if code != 0 || !resp.OK {
		t.Fatalf("user1 start: %+v", resp)
	}
	code, resp = env.call(t, 1000, 1000, sessionRequest{Op: opKill, Session: "abcd2345"}, nil)
	if code != 0 || !resp.OK {
		t.Fatalf("user1 kill: %+v", resp)
	}

	// User 2000 cannot start, kill, copy from, copy onto, or destroy User 1000's stopped session.
	if c, r := env.call(t, 2000, 2000, makeStartReq("abcd2345", "chv", vmm, kernel, tools, img, agents), nil); c != 1 || r.OK {
		t.Fatalf("user2 start of user1 stopped session succeeded: %+v", r)
	}
	if c, r := env.call(t, 2000, 2000, sessionRequest{Op: opKill, Session: "abcd2345"}, nil); c != 1 || r.OK {
		t.Fatalf("user2 kill of user1 session succeeded: %+v", r)
	}
	if c, r := env.call(t, 2000, 2000, copyRequest{Op: opCopy, From: "abcd2345", To: "efgh2345"}, nil); c != 1 || r.OK {
		t.Fatalf("user2 copy from user1 session succeeded: %+v", r)
	}
	if c, r := env.call(t, 2000, 2000, sessionRequest{Op: opDestroy, Session: "abcd2345"}, nil); c != 1 || r.OK {
		t.Fatalf("user2 destroy of user1 session succeeded: %+v", r)
	}

	// User 2000's prune (even after >1h grace) MUST keep User 1000's store files.
	oldTime := env.now.Add(-3 * time.Hour)
	for _, d := range []string{vmm, kernel, tools, img, agents} {
		if err := os.Chtimes(filepath.Join(env.baseDir, "store", "sha256", d), oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
	}
	code, resp = env.call(t, 2000, 2000, pruneRequest{Op: opPrune, Keep: []string{}}, nil)
	if code != 0 || !resp.OK || resp.Removed != 0 {
		t.Fatalf("user2 prune removed user1 files: %+v", resp)
	}
	for _, d := range []string{vmm, kernel, tools, img, agents} {
		if _, err := os.Stat(filepath.Join(env.baseDir, "store", "sha256", d)); err != nil {
			t.Errorf("user2 prune deleted user1 store digest %s", d)
		}
	}
	if _, err := os.Stat(filepath.Join(env.baseDir, "vms", "abcd2345", "session.disk")); err != nil {
		t.Errorf("user1 stopped vm disk disappeared: %v", err)
	}

	// User 1000 can destroy their own session, after which prune cleans old unreferenced files.
	code, resp = env.call(t, 1000, 1000, sessionRequest{Op: opDestroy, Session: "abcd2345"}, nil)
	if code != 0 || !resp.OK {
		t.Fatalf("user1 destroy: %+v", resp)
	}
	if _, err := os.Stat(filepath.Join(env.baseDir, "vms", "abcd2345")); !os.IsNotExist(err) {
		t.Errorf("destroy left vms/abcd2345 behind")
	}
	if _, err := os.Stat(filepath.Join(env.baseDir, "sessions", "abcd2345.json")); !os.IsNotExist(err) {
		t.Errorf("destroy left sessions/abcd2345.json behind")
	}
	code, resp = env.call(t, 2000, 2000, pruneRequest{Op: opPrune, Keep: []string{}}, nil)
	if code != 0 || !resp.OK || resp.Removed != 5 {
		t.Fatalf("prune after destroy = %+v, want removed=5", resp)
	}
}

func TestCopyForkAndCheckpointsAndSymlinkRefusal(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("slot launcher ops test runs on Linux")
	}
	env := newTestLaunchEnv(t)
	defer env.ops.closeAllLeases()

	vmm, kernel, tools, img, agents := seedFiveStoreAssets(t, env)
	code, resp := env.call(t, 1000, 1000, makeStartReq("abcd2345", "chv", vmm, kernel, tools, img, agents), nil)
	if code != 0 || !resp.OK {
		t.Fatalf("start: %+v", resp)
	}
	diskPath := filepath.Join(env.baseDir, "vms", "abcd2345", "session.disk")
	if err := os.WriteFile(diskPath, []byte("disk-state-v1"), 0o660); err != nil {
		t.Fatal(err)
	}
	// Place a sibling log file to prove op `copy` never copies the whole vms/<id>/ folder.
	if err := os.WriteFile(filepath.Join(env.baseDir, "vms", "abcd2345", "vmm.log"), []byte("secret-log"), 0o660); err != nil {
		t.Fatal(err)
	}

	// Checkpoint copy: abcd2345 -> abcd2345/checkpoints/<ts>.
	cpRef := "abcd2345/checkpoints/20261130T120000.000Z"
	code, resp = env.call(t, 1000, 1000, copyRequest{Op: opCopy, From: "abcd2345", To: cpRef}, nil)
	if code != 0 || !resp.OK {
		t.Fatalf("checkpoint copy failed: %+v", resp)
	}
	cpDisk := filepath.Join(env.baseDir, "vms", "abcd2345", "checkpoints", "20261130T120000.000Z.disk")
	if b, err := os.ReadFile(cpDisk); err != nil || string(b) != "disk-state-v1" {
		t.Fatalf("checkpoint disk = %q (err=%v), want disk-state-v1", string(b), err)
	}

	// Fork copy: abcd2345 -> efgh2345 (copies only session.disk, sets owner=1000).
	code, resp = env.call(t, 1000, 1000, copyRequest{Op: opCopy, From: "abcd2345", To: "efgh2345"}, nil)
	if code != 0 || !resp.OK {
		t.Fatalf("fork copy failed: %+v", resp)
	}
	forkDisk := filepath.Join(env.baseDir, "vms", "efgh2345", "session.disk")
	if b, err := os.ReadFile(forkDisk); err != nil || string(b) != "disk-state-v1" {
		t.Fatalf("fork disk = %q (err=%v)", string(b), err)
	}
	if _, err := os.Stat(filepath.Join(env.baseDir, "vms", "efgh2345", "vmm.log")); !os.IsNotExist(err) {
		t.Errorf("fork copy unexpectedly copied sibling vmm.log")
	}

	// Mutate session.disk, verify rewind copy onto running abcd2345 is refused,
	// then stop abcd2345 and rewind via checkpoint copy back onto abcd2345.
	if err := os.WriteFile(diskPath, []byte("disk-state-v2"), 0o660); err != nil {
		t.Fatal(err)
	}
	code, resp = env.call(t, 1000, 1000, copyRequest{Op: opCopy, From: cpRef, To: "abcd2345"}, nil)
	if code != 1 || resp.OK || resp.Code != "launcher_refused" {
		t.Fatalf("rewind copy onto running session = code %d resp %+v, want launcher_refused", code, resp)
	}
	code, resp = env.call(t, 1000, 1000, sessionRequest{Op: opKill, Session: "abcd2345"}, nil)
	if code != 0 || !resp.OK {
		t.Fatalf("kill abcd2345 before rewind failed: %+v", resp)
	}
	code, resp = env.call(t, 1000, 1000, copyRequest{Op: opCopy, From: cpRef, To: "abcd2345"}, nil)
	if code != 0 || !resp.OK {
		t.Fatalf("rewind copy failed: %+v", resp)
	}
	if b, err := os.ReadFile(diskPath); err != nil || string(b) != "disk-state-v1" {
		t.Fatalf("rewound disk = %q (err=%v), want disk-state-v1", string(b), err)
	}

	// Symlink inside vms/<id>/ MUST be refused on start and copy.
	if err := os.Symlink("/etc/passwd", filepath.Join(env.baseDir, "vms", "efgh2345", "evil-link")); err != nil {
		t.Fatal(err)
	}
	if c, r := env.call(t, 1000, 1000, makeStartReq("efgh2345", "chv", vmm, kernel, tools, img, agents), nil); c != 1 || r.OK {
		t.Fatalf("start with symlink inside vms/<id>/ succeeded: %+v", r)
	}
}

func TestVacancyCheckQuarantinesAndLingeringProcessRefuses(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("slot launcher ops test runs on Linux")
	}
	env := newTestLaunchEnv(t)
	defer env.ops.closeAllLeases()

	vmm, kernel, tools, img, agents := seedFiveStoreAssets(t, env)

	// Simulate slot 00 having an unvacated previous allocation whose cgroup was
	// replaced (inode mismatch): ADR 0043 requires quarantining slot 00 and
	// moving on to slot 01.
	slotsRoot, err := os.OpenRoot(filepath.Join(env.baseDir, "slots"))
	if err != nil {
		t.Fatal(err)
	}
	defer slotsRoot.Close()
	staleCg := "/fake/cgroup/test-s00-old12345"
	env.ops.vacancyFail[staleCg] = "previous slot cgroup inode changed"
	if err := writeSlotRecord(slotsRoot, 0, slotRecord{
		Slot:      "test-s00",
		Index:     0,
		Session:   "old23456",
		OwnerUID:  1000,
		SlotUID:   60000,
		Cgroup:    staleCg,
		CgroupIno: 12345,
		BootID:    env.ops.bootID,
		Vacated:   false,
	}, env.ops); err != nil {
		t.Fatal(err)
	}

	code, resp := env.call(t, 1000, 1000, makeStartReq("abcd2345", "chv", vmm, kernel, tools, img, agents), nil)
	if code != 0 || !resp.OK || resp.Slot != "test-s01" {
		t.Fatalf("expected quarantine of slot 00 and start on test-s01, got code=%d resp=%+v", code, resp)
	}
	rec0, ok, err := readSlotRecord(slotsRoot, 0)
	if err != nil || !ok || !rec0.Quarantined {
		t.Fatalf("slot 00 was not quarantined: %+v (ok=%v err=%v)", rec0, ok, err)
	}

	// Surviving process of next free slot UID refuses start with launcher_refused.
	env.ops.killFail["test-s02"] = "a process of test-s02 still runs"
	code, resp = env.call(t, 1000, 1000, makeStartReq("efgh2345", "chv", vmm, kernel, tools, img, agents), nil)
	if code != 1 || resp.OK || resp.Code != "launcher_refused" || !strings.Contains(resp.Error, "still runs") {
		t.Fatalf("lingering process start = code %d resp %+v, want launcher_refused", code, resp)
	}
}

func TestBuildSlotBwrapArgsRequiresUserAndPIDNSWithSyncFD(t *testing.T) {
	vmm := strings.Repeat("a", 64)
	kernel := strings.Repeat("b", 64)
	tools := strings.Repeat("c", 64)
	img := strings.Repeat("d", 64)
	agents := strings.Repeat("e", 64)
	dir := t.TempDir()
	for _, drv := range []string{"chv", "firecracker", "nitro"} {
		t.Run(drv, func(t *testing.T) {
			params := vmmLaunchParams{
				Session:    "abcd2345",
				Slot:       slotAccount{Name: "test-s00", UID: 60000, GID: 60000},
				CallerGID:  1000,
				Driver:     drv,
				VMMPath:    filepath.Join(dir, vmm),
				KernelPath: filepath.Join(dir, kernel),
				ToolsPath:  filepath.Join(dir, tools),
				ImagePath:  filepath.Join(dir, img),
				AgentsPath: filepath.Join(dir, agents),
				VMsDir:     filepath.Join(dir, "vms"),
				SessionDir: filepath.Join(dir, "vms", "abcd2345"),
				APISocket:  filepath.Join(dir, "vms", "abcd2345", "vmm.sock"),
				VsockSock:  filepath.Join(dir, "vms", "abcd2345", "vsock.sock"),
				DiskPath:   filepath.Join(dir, "vms", "abcd2345", "session.disk"),
				ConfigPath: filepath.Join(dir, "vms", "abcd2345", "fc.json"),
				Req:        makeStartReq("abcd2345", drv, vmm, kernel, tools, img, agents),
			}
			spec, cfgJSON, err := buildFixedVMMJail(params)
			if err != nil {
				t.Fatalf("buildFixedVMMJail(%s): %v", drv, err)
			}
			if drv != "chv" && len(cfgJSON) == 0 {
				t.Errorf("%s expected non-empty JSON config", drv)
			}
			args, err := buildSlotBwrapArgs(spec, 3)
			if err != nil {
				t.Fatalf("buildSlotBwrapArgs(%s): %v", drv, err)
			}
			joined := strings.Join(args, " ")
			for _, want := range []string{"--unshare-user", "--unshare-pid", "--unshare-net", "--cap-drop ALL", "--sync-fd 3"} {
				if !strings.Contains(joined, want) {
					t.Errorf("%s bwrap args missing %q:\n%s", drv, want, joined)
				}
			}
			if strings.Contains(joined, "--die-with-parent") {
				t.Errorf("%s slot bwrap args must not include --die-with-parent", drv)
			}
		})
	}
}

func TestStaleSlotCrashAndReuseDoesNotKillOtherUser(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("slot launcher ops test runs on Linux")
	}
	env := newTestLaunchEnv(t)
	t.Cleanup(env.ops.closeAllLeases)
	vmm, kernel, tools, img, agents := seedFiveStoreAssets(t, env)

	// User 1000 starts session abcd2345 on slot 00.
	code, resp := env.call(t, 1000, 1000, makeStartReq("abcd2345", "chv", vmm, kernel, tools, img, agents), nil)
	if code != 0 || !resp.OK || resp.Slot != "test-s00" {
		t.Fatalf("user 1000 start = code %d resp %+v", code, resp)
	}

	// Simulate VMM crashing/exiting cleanly on its own (releasing slot 00's
	// flock lease without calling kill, leaving sessions/abcd2345.json pointing
	// at slot 00).
	env.ops.mu.Lock()
	env.ops.leases[0].release()
	delete(env.ops.leases, 0)
	env.ops.mu.Unlock()

	// User 2000 starts session efgh2345 and reclaims slot 00.
	code, resp = env.call(t, 2000, 2000, makeStartReq("efgh2345", "chv", vmm, kernel, tools, img, agents), nil)
	if code != 0 || !resp.OK || resp.Slot != "test-s00" {
		t.Fatalf("user 2000 reclaim start = code %d resp %+v", code, resp)
	}

	// User 1000 calls kill on abcd2345: must succeed cleanly and MUST NOT kill
	// user 2000's live VMM holding slot 00!
	code, resp = env.call(t, 1000, 1000, sessionRequest{Op: opKill, Session: "abcd2345"}, nil)
	if code != 0 || !resp.OK {
		t.Fatalf("user 1000 stale kill = code %d resp %+v", code, resp)
	}
	code, slotsResp := env.call(t, 2000, 2000, struct {
		Op string `json:"op"`
	}{Op: opSlots}, nil)
	if code != 0 || !slotsResp.OK || !slotsResp.Slots[0].InUse || slotsResp.Slots[0].Session != "efgh2345" || slotsResp.Slots[0].OwnerUID != 2000 {
		t.Fatalf("user 2000 slot 00 was disrupted by user 1000 stale kill: %+v", slotsResp.Slots[0])
	}

	// Now simulate the same crash without calling kill, then restart abcd2345:
	// start must NOT falsely think abcd2345 is still running in slot 00.
	code, resp = env.call(t, 1000, 1000, makeStartReq("abcd2345", "chv", vmm, kernel, tools, img, agents), nil)
	if code != 0 || !resp.OK || resp.Slot != "test-s01" {
		t.Fatalf("user 1000 restart = code %d resp %+v, want test-s01", code, resp)
	}
	env.ops.mu.Lock()
	env.ops.leases[1].release()
	delete(env.ops.leases, 1)
	env.ops.mu.Unlock()
	code, resp = env.call(t, 2000, 2000, makeStartReq("ijkl2345", "chv", vmm, kernel, tools, img, agents), nil)
	if code != 0 || !resp.OK || resp.Slot != "test-s01" {
		t.Fatalf("user 2000 reclaim slot 01 = code %d resp %+v", code, resp)
	}
	code, resp = env.call(t, 1000, 1000, makeStartReq("abcd2345", "chv", vmm, kernel, tools, img, agents), nil)
	if code != 0 || !resp.OK || resp.Slot != "test-s02" {
		t.Fatalf("user 1000 restart after crash+reclaim = code %d resp %+v, want test-s02", code, resp)
	}
}
