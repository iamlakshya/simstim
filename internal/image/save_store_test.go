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
}
