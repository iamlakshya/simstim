package client

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUploadLocalEntriesRefusesSymlinkSwapToSiblingEnv(t *testing.T) {
	remote := t.TempDir()
	local := t.TempDir()
	notes := filepath.Join(local, "notes.txt")
	envFile := filepath.Join(local, ".env")
	if err := os.WriteFile(notes, []byte("harmless\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envFile, []byte("API_KEY=topsecret\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	root, realBase, topName, st, err := openLocalSource(notes)
	if err != nil {
		t.Fatalf("openLocalSource: %v", err)
	}
	defer root.Close()
	entries, _, err := collectLocalEntries(root, realBase, topName, notes, st, CopyOptions{}.withDefaults())
	if err != nil {
		t.Fatalf("collectLocalEntries: %v", err)
	}

	// Swap the checked regular file for a relative symlink pointing to sibling .env.
	if err := os.Remove(notes); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".env", notes); err != nil {
		t.Fatal(err)
	}

	sc := newTestSFTP(t, remote)
	remoteSFTP := testSFTPPath(remote)
	var ue *UserError
	_, _, err = uploadLocalEntries(sc, realBase, remoteSFTP+"/notes.txt", remoteSFTP, false, entries, CopyOptions{}.withDefaults())
	if !errors.As(err, &ue) || ue.Code != "copy_sensitive" {
		t.Fatalf("uploadLocalEntries after symlink swap = %v, want copy_sensitive", err)
	}
	if _, serr := os.Lstat(filepath.Join(remote, "notes.txt")); !errors.Is(serr, os.ErrNotExist) {
		t.Fatal("uploaded sibling .env through swapped symlink")
	}
}

func TestWalkLocalDirEnforcesVisitedDepthAndSkippedCaps(t *testing.T) {
	local := t.TempDir()

	// 1. Symlinks count toward MaxEntries so a symlink flood fails with cp_too_big.
	symDir := filepath.Join(local, "syms")
	if err := os.MkdirAll(symDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(symDir, "ok.txt"), []byte("ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := range 300 {
		name := filepath.Join(symDir, "link-"+strings.Repeat("x", i%10+1)+"-"+string(rune('a'+i%26))+"-"+string(rune('a'+(i/26)%26)))
		target := "/etc/passwd"
		if i == 0 {
			// Also include a dangling symlink whose parent directory does not
			// exist on any OS, matching Windows where /etc does not exist.
			target = filepath.Join(local, "missing-dir", "target")
		}
		if err := os.Symlink(target, name); err != nil {
			t.Fatal(err)
		}
	}
	root, realBase, topName, st, err := openLocalSource(symDir)
	if err != nil {
		t.Fatalf("openLocalSource(syms): %v", err)
	}
	defer root.Close()
	var ue *UserError
	if _, _, err := collectLocalEntries(root, realBase, topName, symDir, st, CopyOptions{MaxEntries: 4, MaxBytes: 1 << 20}); !errors.As(err, &ue) || ue.Code != "cp_too_big" {
		t.Fatalf("symlink flood with MaxEntries=4 = %v, want cp_too_big", err)
	}

	// 2. When within MaxEntries, skipped diagnostics are capped at defaultMaxSkippedEntries + 1.
	_, skipped, err := collectLocalEntries(root, realBase, topName, symDir, st, CopyOptions{MaxEntries: 500, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatalf("collectLocalEntries(MaxEntries=500): %v", err)
	}
	if len(skipped) != defaultMaxSkippedEntries+1 {
		t.Fatalf("len(skipped) = %d, want %d", len(skipped), defaultMaxSkippedEntries+1)
	}
	if !strings.Contains(skipped[len(skipped)-1], "omitted") {
		t.Fatalf("last skipped entry = %q, want omitted summary", skipped[len(skipped)-1])
	}

	// 3. Deeply nested folders past defaultWalkMaxDepth fail with cp_too_big.
	deep := filepath.Join(local, "deep")
	cur := deep
	for range defaultWalkMaxDepth + 2 {
		cur = filepath.Join(cur, "d")
	}
	if err := os.MkdirAll(cur, 0o755); err != nil {
		t.Fatal(err)
	}
	rootDeep, realDeep, topDeep, stDeep, err := openLocalSource(deep)
	if err != nil {
		t.Fatalf("openLocalSource(deep): %v", err)
	}
	defer rootDeep.Close()
	if _, _, err := collectLocalEntries(rootDeep, realDeep, topDeep, deep, stDeep, CopyOptions{}.withDefaults()); !errors.As(err, &ue) || ue.Code != "cp_too_big" {
		t.Fatalf("deep local folder = %v, want cp_too_big", err)
	}
}

func TestUploadLocalEntriesMultiFileByteCapReportsAggregateLimit(t *testing.T) {
	remote := t.TempDir()
	local := t.TempDir()
	dir := filepath.Join(local, "src")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), make([]byte, 60), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.txt"), make([]byte, 60), 0o600); err != nil {
		t.Fatal(err)
	}

	realLocal, err := filepath.EvalSymlinks(local)
	if err != nil {
		t.Fatal(err)
	}
	sc := newTestSFTP(t, remote)
	remoteSFTP := testSFTPPath(remote)
	entries := []localEntry{
		{rootRel: "src/a.txt", remoteRel: "a.txt", size: 60},
		{rootRel: "src/b.txt", remoteRel: "b.txt", size: 60},
	}
	var ue *UserError
	_, _, err = uploadLocalEntries(sc, realLocal, remoteSFTP+"/dst", remoteSFTP, true, entries, CopyOptions{MaxBytes: 100, MaxEntries: 10})
	if !errors.As(err, &ue) || ue.Code != "cp_too_big" {
		t.Fatalf("uploadLocalEntries over aggregate cap = %v, want cp_too_big", err)
	}
	if !strings.Contains(ue.Msg, "101 bytes") || !strings.Contains(ue.Msg, "at most 100 bytes") {
		t.Fatalf("error message = %q, want aggregate total (101 bytes) and limit (100 bytes)", ue.Msg)
	}
}
