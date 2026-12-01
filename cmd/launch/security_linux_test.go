//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestRealEnsureDiskStagedPreservesVMDirMode02770(t *testing.T) {
	if _, err := findTrustedSystemBinary("mkfs.ext4", []string{"/usr/sbin/mkfs.ext4", "/sbin/mkfs.ext4", "/usr/bin/mkfs.ext4"}); err != nil {
		t.Skipf("system mkfs.ext4 unavailable: %v", err)
	}

	base := t.TempDir()
	vmsDir := filepath.Join(base, "vms")
	stagingDir := filepath.Join(base, "store", "incoming")
	if err := os.MkdirAll(vmsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stagingDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Poison PATH with a malicious mkfs.ext4 script to prove EnsureDisk never
	// consults PATH (Finding 1).
	evilBin := t.TempDir()
	sentinel := filepath.Join(t.TempDir(), "pwned")
	if err := os.WriteFile(filepath.Join(evilBin, "mkfs.ext4"), []byte("#!/bin/sh\n: > "+sentinel+"\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", evilBin+":"+os.Getenv("PATH"))

	ops := osRuntimeOps{}
	if err := prepareSessionVMDir(vmsDir, stagingDir, "abcd2345", 16<<20, 0, 0, ops); err != nil {
		t.Fatalf("prepareSessionVMDir(real EnsureDisk): %v", err)
	}
	if _, err := os.Stat(sentinel); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("EnsureDisk executed attacker mkfs.ext4 from PATH! stat=%v", err)
	}

	// vms/<id>/ MUST retain mode 02770 (setgid + group rwx) after EnsureDisk.
	dirFI, err := os.Lstat(filepath.Join(vmsDir, "abcd2345"))
	if err != nil {
		t.Fatal(err)
	}
	wantDirMode := os.ModeSetgid | 0o770
	if got := dirFI.Mode() & (os.ModeSetgid | 0o777); got != wantDirMode {
		t.Fatalf("vms/<id>/ mode after EnsureDisk = %v (%04o), want %v (%04o)", got, got, wantDirMode, wantDirMode)
	}

	// session.disk must exist as a valid ext4 image (magic 0xEF53 at offset 1080) with mode 0660.
	diskPath := filepath.Join(vmsDir, "abcd2345", "session.disk")
	diskFI, err := os.Lstat(diskPath)
	if err != nil {
		t.Fatal(err)
	}
	if !diskFI.Mode().IsRegular() || diskFI.Mode().Perm() != 0o660 {
		t.Fatalf("session.disk mode = %v, want regular 0660", diskFI.Mode())
	}
	f, err := os.Open(diskPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var magic [2]byte
	if _, err := f.ReadAt(magic[:], 1080); err != nil {
		t.Fatalf("read ext4 superblock magic: %v", err)
	}
	if got := binary.LittleEndian.Uint16(magic[:]); got != 0xef53 {
		t.Fatalf("ext4 superblock magic = %#04x, want 0xef53", got)
	}

	// Staging directory must have no leftover temp files.
	entries, err := os.ReadDir(stagingDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("staging dir left %d entries behind", len(entries))
	}
}

func TestTrustedSystemBinaryNeverUsesPATHAndRejectsUntrustedPaths(t *testing.T) {
	evilDir := t.TempDir()
	evilBwrap := filepath.Join(evilDir, "bwrap")
	if err := os.WriteFile(evilBwrap, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", evilDir)

	if _, err := findTrustedSystemBinary("bwrap", []string{evilBwrap}); err == nil {
		t.Fatal("findTrustedSystemBinary accepted path outside standard system prefixes")
	}
	if got, err := findTrustedSystemBinary("bwrap", []string{"/usr/bin/bwrap", "/bin/bwrap"}); err == nil {
		if strings.HasPrefix(got, evilDir) {
			t.Fatalf("findTrustedSystemBinary returned attacker PATH binary %q", got)
		}
	}
}

func TestOpenSessionLogAndCopyRefuseFIFOsAndSymlinksWithoutBlocking(t *testing.T) {
	base := t.TempDir()
	vmsDir := filepath.Join(base, "vms")
	sessDir := filepath.Join(vmsDir, "abcd2345")
	cpDir := filepath.Join(sessDir, "checkpoints")
	if err := os.MkdirAll(cpDir, 0o770); err != nil {
		t.Fatal(err)
	}

	// 1. FIFO at vmm.log must be refused immediately without blocking.
	logFIFO := filepath.Join(sessDir, "vmm.log")
	if err := syscall.Mkfifo(logFIFO, 0o660); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		f, err := openSessionLogInRoot(vmsDir, "abcd2345", 0, 0, osRuntimeOps{})
		if f != nil {
			_ = f.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("openSessionLogInRoot succeeded on FIFO, want error")
		}
	case <-time.After(time.Second):
		t.Fatal("openSessionLogInRoot blocked on FIFO")
	}
	_ = os.Remove(logFIFO)

	// 2. Symlink at vmm.log must be refused.
	outside := filepath.Join(base, "outside.log")
	if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, logFIFO); err != nil {
		t.Fatal(err)
	}
	if f, err := openSessionLogInRoot(vmsDir, "abcd2345", 0, 0, osRuntimeOps{}); err == nil {
		_ = f.Close()
		t.Fatal("openSessionLogInRoot followed symlink")
	}
	_ = os.Remove(logFIFO)

	// 3. Regular vmm.log opens cleanly and sets mode 0660.
	f, err := openSessionLogInRoot(vmsDir, "abcd2345", 0, 0, osRuntimeOps{})
	if err != nil {
		t.Fatalf("openSessionLogInRoot regular: %v", err)
	}
	fi, err := f.Stat()
	_ = f.Close()
	if err != nil || fi.Mode().Perm() != 0o660 {
		t.Fatalf("regular vmm.log stat = (%v, %v), want 0660", fi, err)
	}

	// 4. FIFO at session.disk or checkpoints/<ts>.disk must be refused without blocking.
	diskFIFO := filepath.Join(sessDir, "session.disk")
	if err := syscall.Mkfifo(diskFIFO, 0o660); err != nil {
		t.Fatal(err)
	}
	vmsRoot, err := os.OpenRoot(vmsDir)
	if err != nil {
		t.Fatal(err)
	}
	defer vmsRoot.Close()

	copyDone := make(chan error, 1)
	go func() {
		rf, _, closer, err := openRegularInSessionVM(vmsRoot, "abcd2345", "session.disk", false, "abcd2345", 16<<20)
		if closer != nil {
			closer()
		} else if rf != nil {
			_ = rf.Close()
		}
		copyDone <- err
	}()
	select {
	case err := <-copyDone:
		if err == nil {
			t.Fatal("openRegularInSessionVM succeeded on FIFO session.disk")
		}
	case <-time.After(time.Second):
		t.Fatal("openRegularInSessionVM blocked on FIFO session.disk")
	}

	// 5. prepareSessionVMDir refuses FIFO inside vms/<id>/ without blocking.
	if err := prepareSessionVMDir(vmsDir, filepath.Join(base, "staging"), "abcd2345", 16<<20, 0, 0, osRuntimeOps{}); err == nil {
		t.Fatal("prepareSessionVMDir accepted FIFO inside vms/<id>/")
	}
}

func TestCgroupCreationErrorAndFailedStartQuarantine(t *testing.T) {
	env := newTestLaunchEnv(t)
	t.Cleanup(env.ops.closeAllLeases)
	vmm, kernel, tools, img, agents := seedFiveStoreAssets(t, env)

	// 1. EnsureSubCgroup failure refuses start with launcher_refused instead of
	// silently running without native cgroup accounting (Finding 4).
	env.ops.ensureCgErr = errors.New("cgroup v2 unavailable")
	code, resp := env.call(t, 1000, 1000, makeStartReq("abcd2345", "chv", vmm, kernel, tools, img, agents), nil)
	if code != 1 || resp.OK || resp.Code != "launcher_refused" || !strings.Contains(resp.Error, "cgroup") {
		t.Fatalf("start without cgroup = code %d resp %+v, want launcher_refused", code, resp)
	}
	env.ops.ensureCgErr = nil

	// 2. When StartJailedVMM fails AND post-failure KillSlotProcesses fails,
	// slot 00 MUST be quarantined preserving its Cgroup/CgroupIno instead of
	// being marked Vacated=true.
	env.ops.onStartVMM = func(p vmmLaunchParams) error {
		env.ops.mu.Lock()
		env.ops.killFail[p.Slot.Name] = "a process of " + p.Slot.Name + " still runs"
		env.ops.mu.Unlock()
		return errors.New("bwrap failed after spawn")
	}
	code, resp = env.call(t, 1000, 1000, makeStartReq("abcd2345", "chv", vmm, kernel, tools, img, agents), nil)
	if code != 1 || resp.OK || resp.Code != "launcher_refused" {
		t.Fatalf("failed StartJailedVMM = code %d resp %+v, want launcher_refused", code, resp)
	}
	slotsRoot, err := os.OpenRoot(filepath.Join(env.baseDir, "slots"))
	if err != nil {
		t.Fatal(err)
	}
	defer slotsRoot.Close()
	rec0, ok, err := readSlotRecord(slotsRoot, 0)
	if err != nil || !ok {
		t.Fatalf("readSlotRecord(0) = (%+v, %v, %v)", rec0, ok, err)
	}
	if !rec0.Quarantined || rec0.Vacated || rec0.Cgroup == "" || rec0.CgroupIno == 0 {
		t.Fatalf("failed start with surviving kill error did not quarantine slot 00 preserving cgroup: %+v", rec0)
	}

	// Next start skips quarantined slot 00 and uses slot 01.
	env.ops.onStartVMM = nil
	delete(env.ops.killFail, "test-s00")
	code, resp = env.call(t, 1000, 1000, makeStartReq("efgh2345", "chv", vmm, kernel, tools, img, agents), nil)
	if code != 0 || !resp.OK || resp.Slot != "test-s01" {
		t.Fatalf("start after quarantine = code %d resp %+v, want test-s01", code, resp)
	}
}

func TestPrepareOpOwnershipAndSeededDiskPreservation(t *testing.T) {
	env := newTestLaunchEnv(t)
	t.Cleanup(env.ops.closeAllLeases)
	vmm, kernel, tools, img, agents := seedFiveStoreAssets(t, env)

	// User 1000 prepares session abcd2345 before first start.
	code, resp := env.call(t, 1000, 1000, sessionRequest{Op: opPrepare, Session: "abcd2345"}, nil)
	if code != 0 || !resp.OK || resp.VMsDir == "" {
		t.Fatalf("prepare abcd2345 = code %d resp %+v", code, resp)
	}
	fi, err := os.Lstat(resp.VMsDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode() & (os.ModeSetgid | 0o777); got != (os.ModeSetgid | 0o770) {
		t.Fatalf("prepared vms/<id>/ mode = %04o, want 2770", got)
	}

	// Another user (2000) cannot prepare user 1000's session.
	if c, r := env.call(t, 2000, 2000, sessionRequest{Op: opPrepare, Session: "abcd2345"}, nil); c != 1 || r.OK || r.Code != "launcher_refused" {
		t.Fatalf("user 2000 prepare = code %d resp %+v, want launcher_refused", c, r)
	}

	// Login user writes seeded disk into vms/<id>/session.disk, then starts.
	seeded := []byte("SEEDED-EXT4-REPO-PAYLOAD-1234567890")
	diskPath := filepath.Join(resp.VMsDir, "session.disk")
	if err := os.WriteFile(diskPath, seeded, 0o660); err != nil {
		t.Fatal(err)
	}
	code, sresp := env.call(t, 1000, 1000, makeStartReq("abcd2345", "chv", vmm, kernel, tools, img, agents), nil)
	if code != 0 || !sresp.OK {
		t.Fatalf("start seeded session = code %d resp %+v", code, sresp)
	}
	got, err := os.ReadFile(diskPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(seeded) {
		t.Fatalf("start overwrote seeded session.disk: got %q, want %q", string(got), string(seeded))
	}

	// Running session refuses prepare.
	if c, r := env.call(t, 1000, 1000, sessionRequest{Op: opPrepare, Session: "abcd2345"}, nil); c != 1 || r.OK || r.Code != "launcher_refused" {
		t.Fatalf("prepare while running = code %d resp %+v, want launcher_refused", c, r)
	}
}

func TestVMMConfigWrittenInRootOwnedSlotRunDir(t *testing.T) {
	env := newTestLaunchEnv(t)
	t.Cleanup(env.ops.closeAllLeases)
	vmm, kernel, tools, img, agents := seedFiveStoreAssets(t, env)

	code, resp := env.call(t, 1000, 1000, makeStartReq("abcd2345", "firecracker", vmm, kernel, tools, img, agents), nil)
	if code != 0 || !resp.OK {
		t.Fatalf("firecracker start = code %d resp %+v", code, resp)
	}
	env.ops.mu.Lock()
	params := env.ops.startedParams[len(env.ops.startedParams)-1]
	env.ops.mu.Unlock()

	wantConfig := filepath.Join(env.baseDir, "slots", "00.run", "fc.json")
	if params.ConfigPath != wantConfig {
		t.Fatalf("ConfigPath = %q, want %q (outside caller-writable vms/<id>/)", params.ConfigPath, wantConfig)
	}
	if strings.HasPrefix(params.ConfigPath, params.SessionDir+string(os.PathSeparator)) {
		t.Fatalf("ConfigPath %q must not live inside caller-writable %q", params.ConfigPath, params.SessionDir)
	}

	// Verify writeConfigInSlotRun creates mode 0750 dir and 0640 file with
	// root:slotGID ownership and ignores any pre-existing predictable .fc.json.new.
	slotsDir := filepath.Join(env.baseDir, "slots")
	var chownCalls [][2]int
	recOps := &recordingChownOps{runtimeOps: osRuntimeOps{}, calls: &chownCalls}
	if err := writeConfigInSlotRun(slotsDir, 0, "fc.json", []byte(`{"vcpu_count":2}`), 60000, recOps); err != nil {
		t.Fatalf("writeConfigInSlotRun: %v", err)
	}
	runDir := filepath.Join(slotsDir, "00.run")
	dfi, err := os.Lstat(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := dfi.Mode().Perm(); got != 0o750 {
		t.Fatalf("slots/00.run mode = %04o, want 0750", got)
	}
	ffi, err := os.Lstat(wantConfig)
	if err != nil {
		t.Fatal(err)
	}
	if got := ffi.Mode().Perm(); got != 0o640 {
		t.Fatalf("fc.json mode = %04o, want 0640", got)
	}
	if len(chownCalls) < 2 || chownCalls[0] != [2]int{0, 60000} || chownCalls[1] != [2]int{0, 60000} {
		t.Fatalf("chown calls = %v, want root:slotGID (0:60000) for dir and file", chownCalls)
	}

	// Verify bwrap args bind-mount the root-owned config read-only.
	spec, cfgJSON, err := buildFixedVMMJail(params)
	if err != nil || len(cfgJSON) == 0 {
		t.Fatalf("buildFixedVMMJail: err=%v len=%d", err, len(cfgJSON))
	}
	bwrapArgs, err := buildSlotBwrapArgs(spec, 3)
	if err != nil {
		t.Fatalf("buildSlotBwrapArgs: %v", err)
	}
	if !strings.Contains(strings.Join(bwrapArgs, " "), "--ro-bind "+wantConfig+" "+wantConfig) {
		t.Fatalf("bwrap args missing --ro-bind for root-owned config:\n%s", strings.Join(bwrapArgs, " "))
	}
}

type recordingChownOps struct {
	runtimeOps
	calls *[][2]int
}

func (r *recordingChownOps) ChownFile(_ *os.File, uid, gid int) error {
	*r.calls = append(*r.calls, [2]int{uid, gid})
	return nil
}

func TestPruneWaitsForInFlightStartAndDedupRefreshesModTime(t *testing.T) {
	env := newTestLaunchEnv(t)
	t.Cleanup(env.ops.closeAllLeases)
	vmm, kernel, tools, img, agents := seedFiveStoreAssets(t, env)

	// Age all 5 store files past PruneGrace (2h old).
	shaDir := filepath.Join(env.baseDir, "store", "sha256")
	oldTime := env.now.Add(-2 * time.Hour)
	for _, d := range []string{vmm, kernel, tools, img, agents} {
		if err := os.Chtimes(filepath.Join(shaDir, d), oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
	}

	// Launch prune concurrently while handleStart is between verifyStoreFiles
	// and writeSessionRecord; store flock must hold prune until start finishes.
	pruneDone := make(chan response, 1)
	env.ops.onStartVMM = func(_ vmmLaunchParams) error {
		go func() {
			_, presp := env.call(t, 2000, 2000, pruneRequest{Op: opPrune}, nil)
			pruneDone <- presp
		}()
		time.Sleep(60 * time.Millisecond)
		select {
		case presp := <-pruneDone:
			return errors.New("prune completed before start released store lock: " + presp.Error)
		default:
		}
		return nil
	}

	code, sresp := env.call(t, 1000, 1000, makeStartReq("abcd2345", "chv", vmm, kernel, tools, img, agents), nil)
	if code != 0 || !sresp.OK {
		t.Fatalf("start during concurrent prune = code %d resp %+v", code, sresp)
	}
	presp := <-pruneDone
	if !presp.OK || presp.Removed != 0 {
		t.Fatalf("concurrent prune = %+v, want OK with Removed=0", presp)
	}
	for _, d := range []string{vmm, kernel, tools, img, agents} {
		if _, err := os.Stat(filepath.Join(shaDir, d)); err != nil {
			t.Fatalf("store file %s disappeared after concurrent prune: %v", d, err)
		}
	}

	// Store an extra unreferenced file, age it past PruneGrace, then re-store it
	// (dedup hit): ModTime must refresh so prune keeps it.
	extra := []byte("unreferenced-re-stored-asset")
	extraSHA := shaHex(extra)
	if c, r := env.call(t, 1000, 1000, storeRequest{Op: opStore, SHA256: extraSHA, Size: int64(len(extra))}, extra); c != 0 || !r.OK {
		t.Fatalf("initial store extra = code %d resp %+v", c, r)
	}
	extraPath := filepath.Join(shaDir, extraSHA)
	if err := os.Chtimes(extraPath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if c, r := env.call(t, 1000, 1000, storeRequest{Op: opStore, SHA256: extraSHA, Size: int64(len(extra))}, extra); c != 0 || !r.OK {
		t.Fatalf("dedup store extra = code %d resp %+v", c, r)
	}
	if c, r := env.call(t, 1000, 1000, pruneRequest{Op: opPrune}, nil); c != 0 || !r.OK || r.Removed != 0 {
		t.Fatalf("prune after dedup refresh = code %d resp %+v, want Removed=0", c, r)
	}
	if _, err := os.Stat(extraPath); err != nil {
		t.Fatalf("dedup-refreshed store file was pruned: %v", err)
	}
}

func TestSessionLockTimesOutWhenHeld(t *testing.T) {
	sessionsDir := t.TempDir()
	lockPath := filepath.Join(sessionsDir, "aaaa1111.lock")
	holder, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	if err := syscall.Flock(int(holder.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Flock(int(holder.Fd()), syscall.LOCK_UN) }()

	start := time.Now()
	lock, err := lockSession(sessionsDir, "aaaa1111", 80*time.Millisecond, osRuntimeOps{})
	elapsed := time.Since(start)
	if lock != nil {
		lock.unlock()
		t.Fatal("lockSession acquired already-held lock")
	}
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("lockSession err = %v, want lock wait timed out", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("lockSession waited %s for 80ms timeout", elapsed)
	}
}

func TestCgroupAndProcVacancyChecksFailClosed(t *testing.T) {
	// A cgroup directory missing both cgroup.procs and cgroup.events must fail
	// closed (vacant=false) rather than treating read errors as vacant.
	emptyDir := t.TempDir()
	dev, ino, ok := osRuntimeOps{}.StatDevIno(emptyDir)
	if !ok {
		t.Fatal("StatDevIno failed on temp dir")
	}
	if vacant, reason := (osRuntimeOps{}).CheckCgroupVacancy(emptyDir, dev, ino); vacant || !strings.Contains(reason, "cannot verify cgroup vacancy") {
		t.Fatalf("CheckCgroupVacancy(unreadable cgroup) = (%v, %q), want (false, cannot verify cgroup vacancy)", vacant, reason)
	}

	// Empty cgroup.procs with missing cgroup.events MUST fail closed because
	// cgroup.procs is non-recursive and descendants may still hold processes.
	if err := os.WriteFile(filepath.Join(emptyDir, "cgroup.procs"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if vacant, reason := (osRuntimeOps{}).CheckCgroupVacancy(emptyDir, dev, ino); vacant || !strings.Contains(reason, "cgroup.events") {
		t.Fatalf("CheckCgroupVacancy(procs only, missing events) = (%v, %q), want fail-closed on cgroup.events", vacant, reason)
	}

	// cgroup.events without an explicit "populated 0" line must fail closed.
	if err := os.WriteFile(filepath.Join(emptyDir, "cgroup.events"), []byte("frozen 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if vacant, reason := (osRuntimeOps{}).CheckCgroupVacancy(emptyDir, dev, ino); vacant || !strings.Contains(reason, "populated 0") {
		t.Fatalf("CheckCgroupVacancy(events missing populated 0) = (%v, %q), want fail-closed", vacant, reason)
	}

	// Symlinked cgroup.events inside the directory must be rejected by O_NOFOLLOW.
	realEvents := filepath.Join(t.TempDir(), "real.events")
	if err := os.WriteFile(realEvents, []byte("populated 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(emptyDir, "cgroup.events"))
	if err := os.Symlink(realEvents, filepath.Join(emptyDir, "cgroup.events")); err != nil {
		t.Fatal(err)
	}
	if vacant, _ := (osRuntimeOps{}).CheckCgroupVacancy(emptyDir, dev, ino); vacant {
		t.Fatal("CheckCgroupVacancy followed symlinked cgroup.events")
	}

	// Valid empty cgroup.procs + "populated 0" cgroup.events passes only when
	// both dev and ino match.
	_ = os.Remove(filepath.Join(emptyDir, "cgroup.events"))
	if err := os.WriteFile(filepath.Join(emptyDir, "cgroup.events"), []byte("populated 0\nfrozen 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if vacant, reason := (osRuntimeOps{}).CheckCgroupVacancy(emptyDir, dev+1, ino); vacant || !strings.Contains(reason, "inode changed") {
		t.Fatalf("CheckCgroupVacancy(dev mismatch) = (%v, %q), want identity mismatch", vacant, reason)
	}
	if vacant, reason := (osRuntimeOps{}).CheckCgroupVacancy(emptyDir, dev, ino); !vacant {
		t.Fatalf("CheckCgroupVacancy(vacant cgroup) = (%v, %q), want (true, \"\")", vacant, reason)
	}

	// Symlinked cgroup directory path must be refused by O_NOFOLLOW.
	symCg := filepath.Join(t.TempDir(), "sym-cg")
	if err := os.Symlink(emptyDir, symCg); err != nil {
		t.Fatal(err)
	}
	if vacant, _ := (osRuntimeOps{}).CheckCgroupVacancy(symCg, dev, ino); vacant {
		t.Fatal("CheckCgroupVacancy followed symlinked cgroup directory")
	}

	// Unreadable /proc root must return an error instead of an empty PID list.
	if _, err := findPIDsByUIDInProc(filepath.Join(t.TempDir(), "missing-proc"), 60000, 1); err == nil {
		t.Fatal("findPIDsByUIDInProc(missing) returned nil error, want fail-closed error")
	}
}

func TestSpawnBwrapInCgroupFailsClosedWithoutFallback(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	fakeBin := filepath.Join(t.TempDir(), "fake-bwrap")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\n: > "+marker+"\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer devNull.Close()
	logFile, err := os.Create(filepath.Join(t.TempDir(), "vmm.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()

	// 1. Missing cgroup descriptor with non-empty cgPath must fail closed.
	if _, err := spawnBwrapInCgroup(fakeBin, nil, devNull, logFile, nil, nil, "/fake/cg", nil); err == nil {
		t.Fatal("spawnBwrapInCgroup accepted nil cgFile with non-empty cgPath")
	}

	// 2. Passing a non-cgroup directory FD causes CLONE_INTO_CGROUP to fail;
	// spawnBwrapInCgroup must fail closed instead of retrying without UseCgroupFD.
	notACgroup := t.TempDir()
	cgFD, err := os.OpenFile(notACgroup, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer cgFD.Close()
	if _, err := spawnBwrapInCgroup(fakeBin, nil, devNull, logFile, nil, nil, notACgroup, cgFD); err == nil {
		t.Fatal("spawnBwrapInCgroup fell back to spawning without CLONE_INTO_CGROUP")
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fake bwrap executed despite CLONE_INTO_CGROUP failure (marker stat=%v)", err)
	}
}

func TestKillSlotProcessesFallsBackToPIDFDOnKillAllError(t *testing.T) {
	remaining := map[int]bool{4242: true, 4243: true}
	var killed []int
	killAllCalls := 0
	err := killSlotProcessesLoop(
		"test-s00", 60000, 1,
		func() error {
			killAllCalls++
			return errors.New("EAGAIN: RLIMIT_NPROC exceeded")
		},
		func(pid, wantUID int) {
			if wantUID == 60000 {
				killed = append(killed, pid)
				delete(remaining, pid)
			}
		},
		func(_, _ int) ([]int, error) {
			var out []int
			for p := range remaining {
				out = append(out, p)
			}
			return out, nil
		},
		func(time.Duration) {},
	)
	if err != nil {
		t.Fatalf("killSlotProcessesLoop with failing killAll: %v", err)
	}
	if killAllCalls != 1 || len(killed) != 2 {
		t.Fatalf("killAllCalls=%d killed=%v, want 1 killAll attempt and 2 pidfd fallback kills", killAllCalls, killed)
	}
}

type failChownOnSuffixOps struct {
	*fakeRuntimeOps
	suffix string
}

func (f *failChownOnSuffixOps) ChownFile(file *os.File, uid, gid int) error {
	if file != nil && strings.Contains(file.Name(), f.suffix) {
		return errors.New("injected chown failure on " + file.Name())
	}
	return f.fakeRuntimeOps.ChownFile(file, uid, gid)
}

func TestKillPropagatesMarkSlotVacatedFailureWithoutRemovingCgroup(t *testing.T) {
	env := newTestLaunchEnv(t)
	t.Cleanup(env.ops.closeAllLeases)
	vmm, kernel, tools, img, agents := seedFiveStoreAssets(t, env)

	code, sresp := env.call(t, 1000, 1000, makeStartReq("abcd2345", "chv", vmm, kernel, tools, img, agents), nil)
	if code != 0 || !sresp.OK || sresp.Slot != "test-s00" {
		t.Fatalf("start = code %d resp %+v", code, sresp)
	}

	// Inject a storage failure when writing the vacated 00.json record during kill.
	cfg := env.cfg(1000, 1000)
	cfg.Ops = &failChownOnSuffixOps{fakeRuntimeOps: env.ops, suffix: "00.json"}
	raw, _ := json.Marshal(sessionRequest{Op: opKill, Session: "abcd2345"})
	var out bytes.Buffer
	kcode := runMain(cfg, nil, bytes.NewReader(append(raw, '\n')), &out)
	var kresp response
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &kresp); err != nil {
		t.Fatalf("decode kill resp %q: %v", out.String(), err)
	}
	if kcode != 1 || kresp.OK || !strings.Contains(kresp.Error, "vacate slot") {
		t.Fatalf("kill with failed vacancy write = code %d resp %+v, want refusal", kcode, kresp)
	}

	// Cgroup must STILL be present (not removed before committing Vacated=true),
	// so the next slot acquisition verifies vacancy cleanly without quarantining.
	env.ops.mu.Lock()
	_, cgStillThere := env.ops.cgroups[sresp.Cgroup]
	env.ops.mu.Unlock()
	if !cgStillThere {
		t.Fatalf("cgroup %s was removed before Vacated=true was committed", sresp.Cgroup)
	}

	// Starting a new session succeeds on slot 00 without false quarantine.
	code, resp2 := env.call(t, 1000, 1000, makeStartReq("efgh2345", "chv", vmm, kernel, tools, img, agents), nil)
	if code != 0 || !resp2.OK || resp2.Slot != "test-s00" {
		t.Fatalf("subsequent start = code %d resp %+v, want clean reuse of test-s00", code, resp2)
	}
}

func TestRemoveTreeInRootHandlesDeepTreeWithoutFollowingSymlinks(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside-keep.txt")
	if err := os.WriteFile(outside, []byte("must-stay"), 0o600); err != nil {
		t.Fatal(err)
	}
	vmsDir := filepath.Join(base, "vms")
	sessDir := filepath.Join(vmsDir, "abcd2345")
	cur := sessDir
	for range 120 {
		cur = filepath.Join(cur, "d")
	}
	if err := os.MkdirAll(cur, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cur, "leaf.txt"), []byte("leaf"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(sessDir, "escape-link")); err != nil {
		t.Fatal(err)
	}
	// Intra-root relative symlink to another session inside vms/ must NEVER be followed.
	otherSess := filepath.Join(vmsDir, "efgh2345")
	if err := os.MkdirAll(otherSess, 0o755); err != nil {
		t.Fatal(err)
	}
	otherDisk := filepath.Join(otherSess, "session.disk")
	if err := os.WriteFile(otherDisk, []byte("other-session-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../efgh2345", filepath.Join(sessDir, "intra-root-link")); err != nil {
		t.Fatal(err)
	}

	vmsRoot, err := os.OpenRoot(vmsDir)
	if err != nil {
		t.Fatal(err)
	}
	defer vmsRoot.Close()

	if err := removeTreeInRoot(vmsRoot, "abcd2345"); err != nil {
		t.Fatalf("removeTreeInRoot deep tree: %v", err)
	}
	if _, err := os.Lstat(sessDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("sessDir still present after removeTreeInRoot: %v", err)
	}
	if raw, err := os.ReadFile(outside); err != nil || string(raw) != "must-stay" {
		t.Fatalf("outside file altered through symlink: %q (%v)", string(raw), err)
	}
	if raw, err := os.ReadFile(otherDisk); err != nil || string(raw) != "other-session-data" {
		t.Fatalf("other session disk altered through intra-root symlink: %q (%v)", string(raw), err)
	}
}

func TestCopySizeCapCancellationAndInputDeadlineAndPruneErrors(t *testing.T) {
	// 1. Codex #3: sparseCopy enforces maxBytes, snapshots wantSize, and honours ctx cancellation.
	dir := t.TempDir()
	src, err := os.Create(filepath.Join(dir, "src.disk"))
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if _, err := src.Write([]byte("abcdefghij")); err != nil {
		t.Fatal(err)
	}
	dst, err := os.Create(filepath.Join(dir, "dst.disk"))
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()

	if err := sparseCopy(context.Background(), src, dst, 10, 5); err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("sparseCopy over maxBytes = %v, want exceeds maximum", err)
	}
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sparseCopy(cancelledCtx, src, dst, 10, 100); !errors.Is(err, context.Canceled) {
		t.Fatalf("sparseCopy with cancelled ctx = %v, want context.Canceled", err)
	}
	// Copying with snapshotted wantSize=4 stops at 4 bytes even though src has 10 bytes.
	if err := sparseCopy(context.Background(), src, dst, 4, 100); err != nil {
		t.Fatalf("sparseCopy(wantSize=4): %v", err)
	}
	got, err := os.ReadFile(dst.Name())
	if err != nil || string(got) != "abcd" {
		t.Fatalf("sparseCopy(wantSize=4) wrote %q (err=%v), want \"abcd\"", string(got), err)
	}

	// 2. Codex #4: stalled request line and stalled post-payload EOF terminate via InputTimeout
	// and remove staged store temp files cleanly.
	env := newTestLaunchEnv(t)
	cfg := env.cfg(1000, 1000)
	cfg.InputTimeout = 80 * time.Millisecond

	// 2a. Stalled request line.
	pr1, pw1 := io.Pipe()
	defer pw1.Close()
	resp1 := handleInput(cfg, pr1)
	if resp1.OK || !strings.Contains(resp1.Error, "timed out") {
		t.Fatalf("stalled request = %+v, want input timeout", resp1)
	}

	// 2b. Stalled post-payload EOF during store.
	payload := []byte("hello-store")
	rawReq, _ := json.Marshal(storeRequest{Op: opStore, SHA256: shaHex(payload), Size: int64(len(payload))})
	pr2, pw2 := io.Pipe()
	defer pw2.Close()
	go func() {
		_, _ = pw2.Write(append(rawReq, '\n'))
		_, _ = pw2.Write(payload)
	}()
	resp2 := handleInput(cfg, pr2)
	if resp2.OK || !strings.Contains(resp2.Error, "timed out") {
		t.Fatalf("stalled store EOF = %+v, want input timeout", resp2)
	}
	if entries, err := os.ReadDir(filepath.Join(env.baseDir, "store", "incoming")); err != nil || len(entries) != 0 {
		t.Fatalf("store/incoming left temp files after input timeout: entries=%d err=%v", len(entries), err)
	}

	// 2c. Real blocking *os.File pipes (without O_NONBLOCK, mirroring inherited os.Stdin).
	newBlockingPipe := func(t *testing.T) (*os.File, *os.File) {
		t.Helper()
		var fds [2]int
		if err := unix.Pipe2(fds[:], unix.O_CLOEXEC); err != nil {
			t.Fatalf("unix.Pipe2: %v", err)
		}
		rf := os.NewFile(uintptr(fds[0]), "blocking-stdin")
		wf := os.NewFile(uintptr(fds[1]), "blocking-writer")
		t.Cleanup(func() {
			_ = rf.Close()
			_ = wf.Close()
		})
		if err := rf.SetReadDeadline(time.Now().Add(time.Second)); !errors.Is(err, os.ErrNoDeadline) {
			t.Fatalf("blocking pipe SetReadDeadline = %v, want os.ErrNoDeadline", err)
		}
		return rf, wf
	}

	// Stalled request line on a real blocking *os.File pipe.
	br1, _ := newBlockingPipe(t)
	start1 := time.Now()
	bresp1 := handleInput(cfg, br1)
	if elapsed := time.Since(start1); elapsed > 2*time.Second {
		t.Fatalf("blocking pipe request timeout hung for %s", elapsed)
	}
	if bresp1.OK || !strings.Contains(bresp1.Error, "timed out") {
		t.Fatalf("blocking pipe stalled request = %+v, want input timeout", bresp1)
	}

	// Stalled post-payload EOF on a real blocking *os.File pipe during store.
	br2, bw2 := newBlockingPipe(t)
	go func() {
		_, _ = bw2.Write(append(append([]byte(nil), rawReq...), '\n'))
		_, _ = bw2.Write(payload)
	}()
	start2 := time.Now()
	bresp2 := handleInput(cfg, br2)
	if elapsed := time.Since(start2); elapsed > 2*time.Second {
		t.Fatalf("blocking pipe store EOF timeout hung for %s", elapsed)
	}
	if bresp2.OK || !strings.Contains(bresp2.Error, "timed out") {
		t.Fatalf("blocking pipe stalled store EOF = %+v, want input timeout", bresp2)
	}
	if entries, err := os.ReadDir(filepath.Join(env.baseDir, "store", "incoming")); err != nil || len(entries) != 0 {
		t.Fatalf("store/incoming left temp files after blocking pipe timeout: entries=%d err=%v", len(entries), err)
	}

	// Normal complete store over a real blocking *os.File pipe succeeds cleanly.
	br3, bw3 := newBlockingPipe(t)
	go func() {
		_, _ = bw3.Write(append(append([]byte(nil), rawReq...), '\n'))
		_, _ = bw3.Write(payload)
		_ = bw3.Close()
	}()
	if bresp3 := handleInput(cfg, br3); !bresp3.OK {
		t.Fatalf("blocking pipe valid store = %+v, want OK", bresp3)
	}

	// 3. Agy #13: handlePrune surfaces non-ErrNotExist removal failures instead of OK: true.
	if os.Geteuid() != 0 {
		extra := []byte("stale-unremovable")
		sum := shaHex(extra)
		if c, r := env.call(t, 1000, 1000, storeRequest{Op: opStore, SHA256: sum, Size: int64(len(extra))}, extra); c != 0 || !r.OK {
			t.Fatalf("seed stale store file = code %d resp %+v", c, r)
		}
		shaDir := filepath.Join(env.baseDir, "store", "sha256")
		oldTime := env.now.Add(-2 * time.Hour)
		if err := os.Chtimes(filepath.Join(shaDir, sum), oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(shaDir, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(shaDir, 0o755) })
		c, r := env.call(t, 1000, 1000, pruneRequest{Op: opPrune}, nil)
		if c != 1 || r.OK || !strings.Contains(r.Error, "remove store file") {
			t.Fatalf("prune on read-only sha256 dir = code %d resp %+v, want remove error", c, r)
		}
	}
}

func TestEmptyBootIDStillChecksVacancyAndPriorSlotSafety(t *testing.T) {
	env := newTestLaunchEnv(t)
	t.Cleanup(env.ops.closeAllLeases)
	vmm, kernel, tools, img, agents := seedFiveStoreAssets(t, env)

	// 1. Agy #4: with empty BootID(), slot 00 with an unvacated missing cgroup
	// MUST still fail CheckCgroupVacancy and be quarantined instead of reused.
	env.ops.bootID = ""
	slotsRoot, err := os.OpenRoot(filepath.Join(env.baseDir, "slots"))
	if err != nil {
		t.Fatal(err)
	}
	defer slotsRoot.Close()
	if err := writeSlotRecord(slotsRoot, 0, slotRecord{
		Slot:      "test-s00",
		Index:     0,
		Session:   "aaaa1111",
		OwnerUID:  1000,
		Cgroup:    "/fake/cgroup/missing-empty-boot",
		CgroupIno: 777,
		BootID:    "",
		Vacated:   false,
	}, env.ops); err != nil {
		t.Fatal(err)
	}
	code, resp := env.call(t, 1000, 1000, makeStartReq("bbbb2222", "chv", vmm, kernel, tools, img, agents), nil)
	if code != 0 || !resp.OK || resp.Slot != "test-s01" {
		t.Fatalf("start with empty BootID and bad slot00 = code %d resp %+v, want test-s01", code, resp)
	}
	rec0, ok, err := readSlotRecord(slotsRoot, 0)
	if err != nil || !ok || !rec0.Quarantined {
		t.Fatalf("slot 00 was not quarantined under empty BootID: rec=%+v ok=%v err=%v", rec0, ok, err)
	}

	// 2. Agy #5: prior slot with unvacated cgroup (even after lock released) or
	// corrupt slot JSON must refuse a second start/prepare of the same session.
	env.ops.bootID = "boot-test-1"
	env.ops.closeAllLeases() // simulate lock dropped without vacating cgroup
	env.ops.mu.Lock()
	env.ops.vacancyFail[resp.Cgroup] = "live descendant in cgroup"
	env.ops.mu.Unlock()
	if c, r := env.call(t, 1000, 1000, makeStartReq("bbbb2222", "chv", vmm, kernel, tools, img, agents), nil); c != 1 || r.OK || r.Code != "launcher_refused" {
		t.Fatalf("start with unvacated prior slot = code %d resp %+v, want launcher_refused", c, r)
	}
	if c, r := env.call(t, 1000, 1000, sessionRequest{Op: opPrepare, Session: "bbbb2222"}, nil); c != 1 || r.OK || r.Code != "launcher_refused" {
		t.Fatalf("prepare with unvacated prior slot = code %d resp %+v, want launcher_refused", c, r)
	}
	// Corrupt prior slot JSON must also fail closed.
	if err := os.WriteFile(filepath.Join(env.baseDir, "slots", "01.json"), []byte("{corrupt"), 0o644); err != nil {
		t.Fatal(err)
	}
	if c, r := env.call(t, 1000, 1000, makeStartReq("bbbb2222", "chv", vmm, kernel, tools, img, agents), nil); c != 1 || r.OK || r.Code != "launcher_refused" {
		t.Fatalf("start with corrupt prior slot = code %d resp %+v, want launcher_refused", c, r)
	}
}

func TestStartRecordsOwnershipBeforeVMDirAndStopUsesAuthoritativeSlotRecord(t *testing.T) {
	env := newTestLaunchEnv(t)
	t.Cleanup(env.ops.closeAllLeases)
	vmm, kernel, tools, img, agents := seedFiveStoreAssets(t, env)

	// 1. Agy #6: EnsureSubCgroup fails after prepareSessionVMDir; ownership
	// record MUST already exist so user 2000 cannot claim it and user 1000 can destroy it.
	env.ops.ensureCgErr = errors.New("cgroup create failed")
	code, resp := env.call(t, 1000, 1000, makeStartReq("cccc3333", "chv", vmm, kernel, tools, img, agents), nil)
	if code != 1 || resp.OK {
		t.Fatalf("expected failed start, got code %d resp %+v", code, resp)
	}
	env.ops.ensureCgErr = nil
	if c, r := env.call(t, 2000, 2000, makeStartReq("cccc3333", "chv", vmm, kernel, tools, img, agents), nil); c != 1 || r.OK || r.Code != "launcher_refused" {
		t.Fatalf("other user hijacked failed session: code %d resp %+v", c, r)
	}
	if c, r := env.call(t, 1000, 1000, sessionRequest{Op: opDestroy, Session: "cccc3333"}, nil); c != 0 || !r.OK {
		t.Fatalf("owner could not destroy failed session: code %d resp %+v", c, r)
	}

	// 2. Agy #10: stopOwnedSlotLocked refuses/quarantines when slotUID <= 0 and
	// verifies authoritative srec.Cgroup even when session record has empty Cgroup.
	slotsRoot, err := os.OpenRoot(filepath.Join(env.baseDir, "slots"))
	if err != nil {
		t.Fatal(err)
	}
	defer slotsRoot.Close()
	if err := writeSlotRecord(slotsRoot, 2, slotRecord{
		Slot:      "bad-slot-name",
		Index:     2,
		Session:   "dddd4444",
		OwnerUID:  1000,
		Cgroup:    "/fake/cgroup/auth-cg",
		CgroupIno: 888,
		BootID:    env.ops.bootID,
	}, env.ops); err != nil {
		t.Fatal(err)
	}
	if err := writeSessionRecord(filepath.Join(env.baseDir, "sessions"), "dddd4444", sessionRecord{
		Session:   "dddd4444",
		OwnerUID:  1000,
		OwnerGID:  1000,
		Slot:      "bad-slot-name",
		SlotIndex: 2,
	}, env.ops); err != nil {
		t.Fatal(err)
	}
	if c, r := env.call(t, 1000, 1000, sessionRequest{Op: opKill, Session: "dddd4444"}, nil); c != 1 || r.OK || r.Code != "launcher_refused" {
		t.Fatalf("kill with unresolvable slot UID = code %d resp %+v, want launcher_refused", c, r)
	}
	// With valid slot UID and empty rec.Cgroup, kill must check authoritative srec.Cgroup.
	if err := writeSlotRecord(slotsRoot, 2, slotRecord{
		Slot:      "test-s02",
		Index:     2,
		Session:   "dddd4444",
		OwnerUID:  1000,
		SlotUID:   60002,
		SlotGID:   60002,
		Cgroup:    "/fake/cgroup/unvacated-srec",
		CgroupIno: 889,
		BootID:    env.ops.bootID,
	}, env.ops); err != nil {
		t.Fatal(err)
	}
	if c, r := env.call(t, 1000, 1000, sessionRequest{Op: opKill, Session: "dddd4444"}, nil); c != 1 || r.OK || r.Code != "launcher_refused" || !strings.Contains(r.Error, "cgroup") {
		t.Fatalf("kill ignored authoritative srec.Cgroup: code %d resp %+v, want cgroup refusal", c, r)
	}
}
