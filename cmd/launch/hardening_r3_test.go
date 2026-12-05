package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestHandleCopyRecordsOwnershipBeforeCreatingDestDirOnFailure(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only slot launcher test")
	}
	env := newTestLaunchEnv(t)
	t.Cleanup(env.ops.closeAllLeases)
	vmm, kernel, tools, img, agents := seedFiveStoreAssets(t, env)

	code, resp := env.call(t, 1000, 1000, makeStartReq("src23456", "firecracker", vmm, kernel, tools, img, agents), nil)
	if code != 0 || !resp.OK {
		t.Fatalf("start src: code=%d resp=%+v", code, resp)
	}
	if code, resp := env.call(t, 1000, 1000, sessionRequest{Op: opKill, Session: "src23456"}, nil); code != 0 || !resp.OK {
		t.Fatalf("kill src: code=%d resp=%+v", code, resp)
	}

	env.ops.onCloneOrCopy = func(context.Context, *os.File, *os.File, int64, int64) error {
		return errors.New("simulated copy failure")
	}
	code, resp = env.call(t, 1000, 1000, copyRequest{
		Op: opCopy, From: "src23456", To: "dst23456",
	}, nil)
	if code == 0 || resp.OK {
		t.Fatalf("copy with injected CloneOrCopy error unexpectedly succeeded: %+v", resp)
	}

	// Ownership record must already exist for dst23456 so another user cannot
	// claim the created vm directory and the owner can destroy it cleanly.
	rec, ok, err := readSessionRecord(filepath.Join(env.baseDir, "sessions"), "dst23456")
	if err != nil || !ok || rec.OwnerUID != 1000 {
		t.Fatalf("destination session record missing or wrong owner after failed copy: ok=%v rec=%+v err=%v", ok, rec, err)
	}
	if code, resp := env.call(t, 2000, 2000, sessionRequest{Op: opPrepare, Session: "dst23456"}, nil); code == 0 || resp.OK || resp.Code != "launcher_refused" {
		t.Fatalf("other user was not refused prepare on failed-copy destination: code=%d resp=%+v", code, resp)
	}
	if code, resp := env.call(t, 1000, 1000, sessionRequest{Op: opDestroy, Session: "dst23456"}, nil); code != 0 || !resp.OK {
		t.Fatalf("owner destroy of failed-copy destination failed: code=%d resp=%+v", code, resp)
	}
}

func TestHandleCopyHoldsSharedStoreLockAgainstConcurrentPrune(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only slot launcher test")
	}
	env := newTestLaunchEnv(t)
	t.Cleanup(env.ops.closeAllLeases)
	vmm, kernel, tools, img, agents := seedFiveStoreAssets(t, env)

	// Age all 5 store files past PruneGrace.
	oldTime := env.now.Add(-3 * time.Hour)
	for _, d := range []string{vmm, kernel, tools, img, agents} {
		p := filepath.Join(env.baseDir, "store", "sha256", d)
		if err := os.Chtimes(p, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
	}

	code, resp := env.call(t, 1000, 1000, makeStartReq("cpy23456", "firecracker", vmm, kernel, tools, img, agents), nil)
	if code != 0 || !resp.OK {
		t.Fatalf("start: code=%d resp=%+v", code, resp)
	}
	if code, resp := env.call(t, 1000, 1000, sessionRequest{Op: opKill, Session: "cpy23456"}, nil); code != 0 || !resp.OK {
		t.Fatalf("kill: code=%d resp=%+v", code, resp)
	}

	// Hold exclusive store lock (as handlePrune does) and verify handleCopy
	// blocks on the shared store lock instead of racing destination publication.
	storeDir := filepath.Join(env.baseDir, "store")
	unlockEx, err := lockStore(storeDir, true, time.Second, env.ops)
	if err != nil {
		t.Fatal(err)
	}
	cfg := env.cfg(1000, 1000)
	cfg.LockTimeout = 80 * time.Millisecond
	copyResp := handleCopy(cfg, copyRequest{Op: opCopy, From: "cpy23456", To: "frk23456"})
	unlockEx()
	if copyResp.OK || !strings.Contains(copyResp.Error, "flock store") {
		t.Fatalf("handleCopy did not wait on shared store lock: %+v", copyResp)
	}

	// Once released, copy succeeds and records digests so prune protects them
	// even after source is destroyed.
	if code, resp := env.call(t, 1000, 1000, copyRequest{Op: opCopy, From: "cpy23456", To: "frk23456"}, nil); code != 0 || !resp.OK {
		t.Fatalf("copy after unlock: code=%d resp=%+v", code, resp)
	}
	if code, resp := env.call(t, 1000, 1000, sessionRequest{Op: opDestroy, Session: "cpy23456"}, nil); code != 0 || !resp.OK {
		t.Fatalf("destroy src: code=%d resp=%+v", code, resp)
	}
	if code, resp := env.call(t, 1000, 1000, pruneRequest{Op: opPrune}, nil); code != 0 || !resp.OK || resp.Removed != 0 {
		t.Fatalf("prune removed assets still pinned by copied session: code=%d resp=%+v", code, resp)
	}
}

func TestSparseCopyRejectsTruncatedSource(t *testing.T) {
	dir := t.TempDir()
	src, err := os.CreateTemp(dir, "src-*")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if _, err := src.Write(make([]byte, 512)); err != nil {
		t.Fatal(err)
	}
	dst, err := os.CreateTemp(dir, "dst-*")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()

	err = sparseCopy(context.Background(), src, dst, 4096, 8192)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("sparseCopy(truncated) = %v, want io.ErrUnexpectedEOF", err)
	}
}

func TestDirFSyncErrorPropagatesAndBlocksVacateCgroupRemoval(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only slot launcher test")
	}
	env := newTestLaunchEnv(t)
	t.Cleanup(env.ops.closeAllLeases)
	vmm, kernel, tools, img, agents := seedFiveStoreAssets(t, env)

	code, resp := env.call(t, 1000, 1000, makeStartReq("fsy23456", "firecracker", vmm, kernel, tools, img, agents), nil)
	if code != 0 || !resp.OK {
		t.Fatalf("start: code=%d resp=%+v", code, resp)
	}
	cgPath := resp.Cgroup

	env.ops.mu.Lock()
	env.ops.dirFSyncErr = errors.New("simulated EIO on dir fsync")
	env.ops.mu.Unlock()
	code, resp = env.call(t, 1000, 1000, sessionRequest{Op: opKill, Session: "fsy23456"}, nil)
	env.ops.mu.Lock()
	env.ops.dirFSyncErr = nil
	_, cgStillPresent := env.ops.cgroups[cgPath]
	env.ops.mu.Unlock()

	if code == 0 || resp.OK || !strings.Contains(resp.Error, "fsync") {
		t.Fatalf("kill with DirFSync failure should fail: code=%d resp=%+v", code, resp)
	}
	if !cgStillPresent {
		t.Fatalf("cgroup %s was removed despite DirFSync failure during markSlotVacated", cgPath)
	}

	// Clean up fsy23456 now that DirFSync succeeds again, then verify that a
	// DirFSync failure during start's initial writeSlotRecord also retains the
	// cgroup instead of stranding/quarantining slot 0 on the next start.
	if code, resp := env.call(t, 1000, 1000, sessionRequest{Op: opKill, Session: "fsy23456"}, nil); code != 0 || !resp.OK {
		t.Fatalf("retry kill fsy23456: code=%d resp=%+v", code, resp)
	}
	if code, resp := env.call(t, 1000, 1000, sessionRequest{Op: opPrepare, Session: "fs223456"}, nil); code != 0 || !resp.OK {
		t.Fatalf("prepare fs223456: code=%d resp=%+v", code, resp)
	}

	env.ops.mu.Lock()
	env.ops.dirFSyncErr = errors.New("simulated EIO on start slot dir fsync")
	env.ops.mu.Unlock()
	code, resp = env.call(t, 1000, 1000, makeStartReq("fs223456", "firecracker", vmm, kernel, tools, img, agents), nil)
	env.ops.mu.Lock()
	env.ops.dirFSyncErr = nil
	var retainedCG string
	for p := range env.ops.cgroups {
		if strings.Contains(p, "fs223456") {
			retainedCG = p
		}
	}
	env.ops.mu.Unlock()
	if code == 0 || resp.OK || !strings.Contains(resp.Error, "fsync") {
		t.Fatalf("start with DirFSync failure should fail: code=%d resp=%+v", code, resp)
	}
	if retainedCG == "" {
		t.Fatalf("cgroup for fs223456 was removed despite DirFSync failure during start writeSlotRecord")
	}

	// Once DirFSync recovers, the next start must retire the pending cgroup and
	// reuse slot 0 cleanly rather than quarantining it for a missing cgroup.
	code, resp2 := env.call(t, 1000, 1000, makeStartReq("fs323456", "firecracker", vmm, kernel, tools, img, agents), nil)
	if code != 0 || !resp2.OK || resp2.Slot != "test-s00" {
		t.Fatalf("next start after transient DirFSync failure should reuse slot 0: code=%d resp=%+v", code, resp2)
	}
	env.ops.mu.Lock()
	_, oldStillPresent := env.ops.cgroups[retainedCG]
	env.ops.mu.Unlock()
	if oldStillPresent {
		t.Fatalf("retained cgroup %s was not retired on subsequent slot 0 reuse", retainedCG)
	}
	if code, slotsResp := env.call(t, 1000, 1000, slotsRequest{Op: opSlots}, nil); code != 0 || !slotsResp.OK || slotsResp.Slots[0].Quarantined {
		t.Fatalf("slot 0 quarantined after transient start DirFSync failure: code=%d resp=%+v", code, slotsResp)
	}
}

func TestRemoveCgroupFailureRetainsPendingIdentityAndRetries(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only slot launcher test")
	}
	env := newTestLaunchEnv(t)
	t.Cleanup(env.ops.closeAllLeases)
	vmm, kernel, tools, img, agents := seedFiveStoreAssets(t, env)

	code, resp := env.call(t, 1000, 1000, makeStartReq("cgf23456", "firecracker", vmm, kernel, tools, img, agents), nil)
	if code != 0 || !resp.OK {
		t.Fatalf("start: code=%d resp=%+v", code, resp)
	}
	cgPath := resp.Cgroup

	// Make RemoveCgroup fail transiently on kill.
	env.ops.mu.Lock()
	env.ops.removeCgFail[cgPath] = errors.New("simulated EBUSY removing cgroup")
	env.ops.mu.Unlock()

	code, resp = env.call(t, 1000, 1000, sessionRequest{Op: opKill, Session: "cgf23456"}, nil)
	if code == 0 || resp.OK || !strings.Contains(resp.Error, "EBUSY") {
		t.Fatalf("kill with RemoveCgroup error should fail: code=%d resp=%+v", code, resp)
	}

	// Slot record must retain verified pending cgroup identity for retry.
	slotsRoot, err := os.OpenRoot(filepath.Join(env.baseDir, "slots"))
	if err != nil {
		t.Fatal(err)
	}
	defer slotsRoot.Close()
	srec, ok, err := readSlotRecord(slotsRoot, 0)
	if err != nil || !ok || !srec.Vacated || srec.PendingCgroup != cgPath || srec.PendingCgroupIno == 0 {
		t.Fatalf("expected vacated slot with PendingCgroup=%q, got ok=%v rec=%+v err=%v", cgPath, ok, srec, err)
	}

	// A new start on slot 0 must also fail to reuse slot 0 while pending cleanup fails,
	// moving to slot 1 instead of overwriting PendingCgroup.
	code, resp2 := env.call(t, 1000, 1000, makeStartReq("oth23456", "firecracker", vmm, kernel, tools, img, agents), nil)
	if code != 0 || !resp2.OK || resp2.Slot == "test-s00" {
		t.Fatalf("new start should skip slot 0 while PendingCgroup fails: code=%d resp=%+v", code, resp2)
	}
	srecStill, _, _ := readSlotRecord(slotsRoot, 0)
	if srecStill.PendingCgroup != cgPath {
		t.Fatalf("slot 0 PendingCgroup was overwritten: %+v", srecStill)
	}

	// Clear the failure and retry kill: pending cgroup must be removed and cleared.
	env.ops.mu.Lock()
	delete(env.ops.removeCgFail, cgPath)
	env.ops.mu.Unlock()
	code, resp = env.call(t, 1000, 1000, sessionRequest{Op: opKill, Session: "cgf23456"}, nil)
	if code != 0 || !resp.OK {
		t.Fatalf("retry kill after cgroup error cleared: code=%d resp=%+v", code, resp)
	}
	srecFinal, ok, err := readSlotRecord(slotsRoot, 0)
	if err != nil || !ok || srecFinal.PendingCgroup != "" {
		t.Fatalf("expected PendingCgroup cleared after retry, got ok=%v rec=%+v err=%v", ok, srecFinal, err)
	}
	env.ops.mu.Lock()
	_, stillExists := env.ops.cgroups[cgPath]
	env.ops.mu.Unlock()
	if stillExists {
		t.Fatalf("cgroup %s still present after retry kill", cgPath)
	}
}
