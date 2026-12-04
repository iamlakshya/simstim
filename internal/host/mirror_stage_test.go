package host

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
)

func TestCopyFileBetweenRootsBoundedEnforcesCapAndRemovesPartial(t *testing.T) {
	srcDir := t.TempDir()
	dstDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "big.bin"), []byte("0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	srcRoot, err := os.OpenRoot(srcDir)
	if err != nil {
		t.Fatal(err)
	}
	defer srcRoot.Close()
	dstRoot, err := os.OpenRoot(dstDir)
	if err != nil {
		t.Fatal(err)
	}
	defer dstRoot.Close()

	if _, err := copyFileBetweenRootsBounded(srcRoot, "big.bin", dstRoot, "out.bin", 0o600, 8); !errors.Is(err, errCopyTooBig) {
		t.Fatalf("copyFileBetweenRootsBounded(16B, max=8) = %v, want errCopyTooBig", err)
	}
	if _, err := os.Stat(filepath.Join(dstDir, "out.bin")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial target file left behind after overflow: %v", err)
	}

	n, err := copyFileBetweenRootsBounded(srcRoot, "big.bin", dstRoot, "ok.bin", 0o600, 16)
	if err != nil || n != 16 {
		t.Fatalf("copyFileBetweenRootsBounded(16B, max=16) = (%d, %v), want (16, nil)", n, err)
	}
}

func TestStageConversationAndGuestSeedEnforceActualByteAndEntryCaps(t *testing.T) {
	// 1. copyStageTreeToRoot enforces tightened entry and byte caps.
	oldEntries, oldBytes := maxStageCopyEntries, maxStageCopyBytes
	t.Cleanup(func() {
		maxStageCopyEntries = oldEntries
		maxStageCopyBytes = oldBytes
	})

	stageDir := t.TempDir()
	dstDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(stageDir, "ws"), 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		if err := os.WriteFile(filepath.Join(stageDir, "ws", fmt.Sprintf("f%d.txt", i)), []byte("hello"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	srcRoot, err := os.OpenRoot(stageDir)
	if err != nil {
		t.Fatal(err)
	}
	defer srcRoot.Close()
	dstRoot, err := os.OpenRoot(dstDir)
	if err != nil {
		t.Fatal(err)
	}
	defer dstRoot.Close()

	maxStageCopyEntries = 3
	if err := copyStageTreeToRoot(srcRoot, "ws", dstRoot, "", false); !isProtoErrorCode(err, "cp_too_big") {
		t.Fatalf("copyStageTreeToRoot over entry cap = %v, want cp_too_big", err)
	}

	maxStageCopyEntries = 100
	maxStageCopyBytes = 10
	if err := copyStageTreeToRoot(srcRoot, "ws", dstRoot, "", false); !isProtoErrorCode(err, "cp_too_big") {
		t.Fatalf("copyStageTreeToRoot over byte cap = %v, want cp_too_big", err)
	}

	// 2. Zero-git guest seeding caps .bundle and .patch copies under maxStageCopyBytes.
	bundleRel := "repo.bundle"
	validOID := strings.Repeat("a", 40)
	bundleBody := fmt.Sprintf("# v2 git bundle\n%s refs/heads/main\n\n%s", validOID, strings.Repeat("x", 64))
	if err := os.WriteFile(filepath.Join(stageDir, bundleRel), []byte(bundleBody), 0o600); err != nil {
		t.Fatal(err)
	}
	maxStageCopyBytes = 32
	m := &Manifest{
		ID:   "seed2345",
		Cwd:  "/work",
		Wall: &WallRecord{WorkspaceGuest: "/work"},
	}
	err = stageMicroVMReposForGuest(m, srcRoot, t.TempDir(), []api.SeedRepoSpec{
		{Name: "app", Branch: "main", BundleRel: bundleRel},
	})
	if !isProtoErrorCode(err, "cp_too_big") {
		t.Fatalf("stageMicroVMReposForGuest oversized bundle = %v, want cp_too_big", err)
	}

	// Patch overflow also fails with cp_too_big.
	patchRel := "repo.patch"
	if err := os.WriteFile(filepath.Join(stageDir, patchRel), []byte(strings.Repeat("p", 64)), 0o600); err != nil {
		t.Fatal(err)
	}
	maxStageCopyBytes = int64(len(bundleBody) + 10)
	err = stageMicroVMReposForGuest(m, srcRoot, t.TempDir(), []api.SeedRepoSpec{
		{Name: "app", Branch: "main", BundleRel: bundleRel, PatchRel: patchRel},
	})
	if !isProtoErrorCode(err, "cp_too_big") {
		t.Fatalf("stageMicroVMReposForGuest oversized patch = %v, want cp_too_big", err)
	}

	// 3. copyConversationStage enforces tightened entry cap and byte cap.
	oldConvEntries := maxConversationEntries
	t.Cleanup(func() { maxConversationEntries = oldConvEntries })
	convStage := t.TempDir()
	convDir := filepath.Join(convStage, "conv", ".claude")
	if err := os.MkdirAll(convDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		if err := os.WriteFile(filepath.Join(convDir, fmt.Sprintf("c%d.jsonl", i)), []byte("0123456789"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	maxConversationEntries = 3
	if _, err := copyConversationStage(convStage, "conv", t.TempDir(), []string{".claude"}, 1<<20); !isProtoErrorCode(err, "cp_too_big") {
		t.Fatalf("copyConversationStage over entry cap = %v, want cp_too_big", err)
	}
	maxConversationEntries = 100
	if _, err := copyConversationStage(convStage, "conv", t.TempDir(), []string{".claude"}, 15); !isProtoErrorCode(err, "cp_too_big") {
		t.Fatalf("copyConversationStage over byte cap = %v, want cp_too_big", err)
	}
}

func TestLoadMirrorHomeFilesEnforcesWalkEntryCapAndEarlyStopsAtMaxFiles(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	// 1. Entry cap stops wide empty-directory trees.
	oldMax := maxMirrorWalkEntries
	t.Cleanup(func() { maxMirrorWalkEntries = oldMax })
	maxMirrorWalkEntries = 10

	id := "mcap2345"
	mhDir := mirrorHomeDir(id)
	for i := range 15 {
		if err := os.MkdirAll(filepath.Join(mhDir, fmt.Sprintf("d%02d", i)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := LoadMirrorHomeFiles(id); err == nil || !strings.Contains(err.Error(), "maximum entry count") {
		t.Fatalf("LoadMirrorHomeFiles over entry cap = %v, want maximum entry count error", err)
	}

	// 2. Early exit stops once api.MaxMirrorHomeFiles regular files are collected.
	maxMirrorWalkEntries = 10_000
	id2 := "mful2345"
	mhDir2 := mirrorHomeDir(id2)
	if err := os.MkdirAll(filepath.Join(mhDir2, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range api.MaxMirrorHomeFiles + 10 {
		p := filepath.Join(mhDir2, ".claude", fmt.Sprintf("f%04d.json", i))
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := LoadMirrorHomeFiles(id2)
	if err != nil {
		t.Fatalf("LoadMirrorHomeFiles at cap: %v", err)
	}
	if len(files) != api.MaxMirrorHomeFiles {
		t.Fatalf("LoadMirrorHomeFiles len = %d, want %d", len(files), api.MaxMirrorHomeFiles)
	}
	_ = paths.SessionDir(id)
}
