package image

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func copyTreeForTest(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm()|0o200)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			_ = out.Close()
			return err
		}
		return out.Close()
	})
	if err != nil {
		t.Fatalf("copyTreeForTest(%s -> %s): %v", src, dst, err)
	}
}

func buildSmallSaveTar(t *testing.T, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range []struct {
		name string
		dir  bool
		body string
	}{
		{"etc", true, ""},
		{"etc/hello.txt", false, content},
	} {
		hdr := &tar.Header{Name: e.name, Mode: 0o644, Typeflag: tar.TypeReg, Size: int64(len(e.body))}
		if e.dir {
			hdr.Mode = 0o755
			hdr.Typeflag = tar.TypeDir
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if e.body != "" {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestPromoteStagedSaveRequiresRootfsAndPreservesStagingOnRetry(t *testing.T) {
	store := NewStore(t.TempDir())
	t.Cleanup(func() { _ = RemoveTree(store.Dir) })
	rawTar := buildSmallSaveTar(t, "hello-save-store\n")

	// 1. Missing staged rootfs when meta.HasRootfs is true must fail closed
	// rather than publishing an incomplete image without rootfs/.
	saveID1 := NewSaveID()
	stageDir1, err := store.IncomingDir(saveID1)
	if err != nil {
		t.Fatal(err)
	}
	meta1, err := StageSaveFromTar(bytes.NewReader(rawTar), stageDir1, saveID1, SaveStageConfig{
		Ref:  "missing-rf",
		Arch: "amd64",
	})
	if err != nil {
		t.Fatalf("StageSaveFromTar(1): %v", err)
	}
	if !meta1.HasRootfs {
		t.Fatal("expected meta1.HasRootfs == true")
	}
	if err := RemoveTree(filepath.Join(stageDir1, "rootfs")); err != nil {
		t.Fatalf("RemoveTree staged rootfs: %v", err)
	}
	if _, _, err := store.KeepSaved(saveID1); err == nil {
		t.Fatal("KeepSaved succeeded despite missing staged rootfs tree")
	}
	hex1, err := ParseSHA256(meta1.Digest)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := store.HasRootfs(hex1); ok {
		t.Fatal("HasRootfs should remain false after failed KeepSaved")
	}
	if _, err := os.Stat(store.recordPath(hex1)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("image.json should not be published when rootfs is missing: err=%v", err)
	}

	// 2. Stage a complete image and clone its staged payload for saveID3 before
	// committing saveID2, so both stages share the exact same ext4 image digest.
	saveID2 := NewSaveID()
	stageDir2, err := store.IncomingDir(saveID2)
	if err != nil {
		t.Fatal(err)
	}
	meta2, err := StageSaveFromTar(bytes.NewReader(rawTar), stageDir2, saveID2, SaveStageConfig{
		Ref:  "first-ref",
		Arch: "amd64",
	})
	if err != nil {
		t.Fatalf("StageSaveFromTar(2): %v", err)
	}
	saveID3 := NewSaveID()
	stageDir3, err := store.IncomingDir(saveID3)
	if err != nil {
		t.Fatal(err)
	}
	copyTreeForTest(t, stageDir2, stageDir3)
	meta3 := meta2
	meta3.SaveID = saveID3
	meta3.Ref = "second-ref"
	meta3Bytes, err := json.Marshal(meta3)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageDir3, "save.json"), meta3Bytes, 0o600); err != nil {
		t.Fatal(err)
	}

	rec2, _, err := store.KeepSaved(saveID2)
	if err != nil {
		t.Fatalf("KeepSaved(2): %v", err)
	}
	if _, err := os.Stat(store.incomingLockPath(saveID2)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("KeepSaved left incoming lock file behind: err=%v", err)
	}

	// 3. With dstImg and dstRF already valid for hex2, force writeRecord to fail
	// by replacing image.json with a directory, then remove the directory and
	// verify retrying KeepSaved(saveID3) succeeds (staging was not stripped).
	hex2, err := ParseSHA256(rec2.Digest)
	if err != nil {
		t.Fatal(err)
	}
	recPath := store.recordPath(hex2)
	if err := os.Remove(recPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(recPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.KeepSaved(saveID3); err == nil {
		t.Fatal("expected KeepSaved(3) to fail when image.json is a directory")
	}
	if _, err := os.Stat(filepath.Join(stageDir3, "rootfs.img")); err != nil {
		t.Fatalf("staged rootfs.img lost after failed KeepSaved on existing digest: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stageDir3, "rootfs")); err != nil {
		t.Fatalf("staged rootfs/ lost after failed KeepSaved on existing digest: %v", err)
	}
	if err := os.Remove(recPath); err != nil {
		t.Fatal(err)
	}
	rec3, _, err := store.KeepSaved(saveID3)
	if err != nil {
		t.Fatalf("retry KeepSaved(3) failed: %v", err)
	}
	if rec3.Ref != "second-ref" {
		t.Fatalf("rec3.Ref = %q, want second-ref", rec3.Ref)
	}

	// 4. Orphaned incoming .<saveID>.lock files older than pruneKeepArrived are cleaned.
	orphanID := NewSaveID()
	orphanLock := store.incomingLockPath(orphanID)
	if err := os.MkdirAll(filepath.Dir(orphanLock), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(orphanLock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(orphanLock, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	store.pruneIncoming(time.Now())
	if _, err := os.Stat(orphanLock); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected orphaned incoming lock file to be pruned, err=%v", err)
	}

	// 4b. KeepSaved on a missing saveID when images/incoming/ already exists
	// must return CodeNotFound without creating a stray .<saveID>.lock file.
	missingID := NewSaveID()
	if _, _, err := store.KeepSaved(missingID); err == nil {
		t.Fatal("KeepSaved(missingID) unexpectedly succeeded")
	} else if ie, ok := AsError(err); !ok || ie.Code != CodeNotFound {
		t.Fatalf("KeepSaved(missingID) err = %v, want CodeNotFound", err)
	}
	if _, statErr := os.Stat(store.incomingLockPath(missingID)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("KeepSaved(missingID) left stray lock file behind: err=%v", statErr)
	}

	// 5. Releasing an incoming lock with removeLock=true while a waiter is
	// queued must NOT unlink .<saveID>.lock (preventing flock inode splits):
	// the waiter acquires the same inode and a third caller must see ErrBusy.
	contendID := NewSaveID()
	unlockA, err := store.LockIncoming(contendID)
	if err != nil {
		t.Fatalf("LockIncoming(A): %v", err)
	}
	bQueued := make(chan struct{})
	origHook := beforeIncomingSaveLock
	beforeIncomingSaveLock = func() {
		close(bQueued)
	}
	t.Cleanup(func() { beforeIncomingSaveLock = origHook })
	bGot := make(chan func(bool), 1)
	bErr := make(chan error, 1)
	go func() {
		u, lerr := store.LockIncoming(contendID)
		if lerr != nil {
			bErr <- lerr
			return
		}
		bGot <- u
	}()
	<-bQueued
	beforeIncomingSaveLock = nil
	unlockA(true)
	select {
	case lerr := <-bErr:
		t.Fatalf("LockIncoming(B): %v", lerr)
	case unlockB := <-bGot:
		// While B holds the lock, C must NOT acquire a fresh inode concurrently.
		if unlockC, cerr := store.tryLockIncoming(contendID, 10*time.Millisecond); cerr == nil {
			unlockC(false)
			unlockB(false)
			t.Fatal("LockIncoming(C) succeeded concurrently with holder B (flock inode split)")
		}
		// While stageDir exists, removeIncomingLockIfUnused must preserve the lock file.
		cStage, err := store.IncomingDir(contendID)
		if err != nil {
			unlockB(false)
			t.Fatal(err)
		}
		if err := os.MkdirAll(cStage, 0o700); err != nil {
			unlockB(false)
			t.Fatal(err)
		}
		unlockB(true)
		if _, err := os.Stat(store.incomingLockPath(contendID)); err != nil {
			t.Fatalf("incoming lock file removed while stageDir still existed: %v", err)
		}
		if err := RemoveTree(cStage); err != nil {
			t.Fatal(err)
		}
		// Once idle and stageDir is gone, lock file is cleanly removed.
		unlockD, err := store.LockIncoming(contendID)
		if err != nil {
			t.Fatalf("LockIncoming(D): %v", err)
		}
		unlockD(true)
		if _, err := os.Stat(store.incomingLockPath(contendID)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected idle incoming lock file to be removed, err=%v", err)
		}
	}
}

func TestPinSavedLockfile(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "images.lock")
	d1 := "sha256:" + strings.Repeat("a", 64)
	d2 := "sha256:" + strings.Repeat("b", 64)
	r1 := strings.Repeat("1", 64)
	r2 := strings.Repeat("2", 64)

	entry, err := PinSaved(lockPath, "devtools", d1, "box-a", LockPlatform{
		Arch:       "amd64",
		Digest:     d1,
		RootHash:   r1,
		DataBlocks: 128,
		RootFrom:   "box-a",
	}, false)
	if err != nil {
		t.Fatalf("PinSaved first: %v", err)
	}
	if entry.HostID != "box-a" || entry.Digest != d1 || len(entry.Platforms) != 1 || entry.Platforms[0].RootHash != r1 {
		t.Fatalf("unexpected lock entry: %+v", entry)
	}

	// Same host without replace fails with image_exists.
	if err := CheckSavedRefAvailable(lockPath, "devtools", "box-a", false); err == nil {
		t.Fatal("expected image_exists on same host without replace")
	} else if ie, ok := AsError(err); !ok || ie.Code != CodeExists {
		t.Fatalf("expected CodeExists, got %v", err)
	}

	// Another host fails with image_elsewhere even with replace=true.
	if err := CheckSavedRefAvailable(lockPath, "devtools", "box-b", true); err == nil {
		t.Fatal("expected image_elsewhere on second host")
	} else if ie, ok := AsError(err); !ok || ie.Code != CodeElsewhere {
		t.Fatalf("expected CodeElsewhere, got %v", err)
	}

	// Same host with replace=true updates digest and root hash.
	entry2, err := PinSaved(lockPath, "devtools", d2, "box-a", LockPlatform{
		Arch:       "amd64",
		Digest:     d2,
		RootHash:   r2,
		DataBlocks: 256,
		RootFrom:   "box-a",
	}, true)
	if err != nil {
		t.Fatalf("PinSaved replace: %v", err)
	}
	if entry2.Digest != d2 || entry2.Platforms[0].RootHash != r2 {
		t.Fatalf("replace did not update entry: %+v", entry2)
	}
}

func TestUnpinSavedLockfile(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "images.lock")
	d1 := "sha256:" + strings.Repeat("a", 64)
	d2 := "sha256:" + strings.Repeat("b", 64)
	d3 := "sha256:" + strings.Repeat("c", 64)
	r1 := strings.Repeat("1", 64)

	// Missing images.lock returns nil without creating the file.
	dropped, err := UnpinSaved(lockPath, "box-a", d1)
	if err != nil || len(dropped) != 0 {
		t.Fatalf("UnpinSaved(missing file) = (%v, %v), want (nil, nil)", dropped, err)
	}
	if _, statErr := os.Stat(lockPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("UnpinSaved created images.lock on empty miss: err=%v", statErr)
	}

	// Pin a pulled OCI image (no host_id), two saved images on box-a pointing to d1,
	// one saved image on box-a pointing to d2, and one saved image on box-b pointing to d1.
	if _, _, _, err := Pin(lockPath, "ghcr.io/acme/dev:1", d1, "box-a", false); err != nil {
		t.Fatalf("Pin OCI: %v", err)
	}
	for _, tc := range []struct {
		ref, digest, host string
	}{
		{"zeta", d1, "box-a"},
		{"alpha", d1, "box-a"},
		{"newer", d2, "box-a"},
		{"other-host", d1, "box-b"},
	} {
		if _, err := PinSaved(lockPath, tc.ref, tc.digest, tc.host, LockPlatform{
			Arch: "amd64", Digest: tc.digest, RootHash: r1, DataBlocks: 64, RootFrom: tc.host,
		}, false); err != nil {
			t.Fatalf("PinSaved(%s): %v", tc.ref, err)
		}
	}

	// Removing d3 (not pinned) leaves everything untouched.
	dropped, err = UnpinSaved(lockPath, "box-a", d3)
	if err != nil || len(dropped) != 0 {
		t.Fatalf("UnpinSaved(unmatched digest) = (%v, %v), want empty", dropped, err)
	}

	// Removing d1 on box-a drops only alpha and zeta (sorted), keeping OCI pin,
	// newer (different digest on box-a) and other-host (same digest on box-b).
	dropped, err = UnpinSaved(lockPath, "box-a", d1)
	if err != nil {
		t.Fatalf("UnpinSaved(box-a, d1): %v", err)
	}
	if strings.Join(dropped, ",") != "alpha,zeta" {
		t.Fatalf("dropped = %v, want [alpha zeta]", dropped)
	}

	lf, err := LoadLock(lockPath)
	if err != nil {
		t.Fatalf("LoadLock: %v", err)
	}
	for _, gone := range []string{"alpha", "zeta"} {
		if _, ok := lf.Find(gone); ok {
			t.Errorf("expected %q to be removed from images.lock", gone)
		}
	}
	for _, kept := range []string{"ghcr.io/acme/dev:1", "newer", "other-host"} {
		if _, ok := lf.Find(kept); !ok {
			t.Errorf("expected %q to stay in images.lock", kept)
		}
	}

	// Removing d1 on box-b now drops only other-host, still leaving the OCI pin.
	dropped, err = UnpinSaved(lockPath, "box-b", d1)
	if err != nil || strings.Join(dropped, ",") != "other-host" {
		t.Fatalf("UnpinSaved(box-b, d1) = (%v, %v), want [other-host]", dropped, err)
	}
	lf, err = LoadLock(lockPath)
	if err != nil {
		t.Fatalf("LoadLock after box-b: %v", err)
	}
	if _, ok := lf.Find("ghcr.io/acme/dev:1"); !ok {
		t.Errorf("pulled OCI pin was unexpectedly removed")
	}
	if _, ok := lf.Find("other-host"); ok {
		t.Errorf("other-host pin was not removed")
	}
}
