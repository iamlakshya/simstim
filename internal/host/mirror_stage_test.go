package host

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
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

	// Failed copy over an existing file must preserve both the destination and
	// any hard-linked alias without leaving temporary files behind (Codex #1).
	existingPath := filepath.Join(dstDir, "notes.txt")
	aliasPath := filepath.Join(dstDir, "alias.txt")
	if err := os.WriteFile(existingPath, []byte("precious-work"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(existingPath, aliasPath); err != nil {
		t.Fatal(err)
	}
	if _, err := copyFileBetweenRootsBounded(srcRoot, "big.bin", dstRoot, "notes.txt", 0o600, 8); !errors.Is(err, errCopyTooBig) {
		t.Fatalf("copyFileBetweenRootsBounded(overwrite overflow) = %v, want errCopyTooBig", err)
	}
	for _, p := range []string{existingPath, aliasPath} {
		got, rerr := os.ReadFile(p)
		if rerr != nil || string(got) != "precious-work" {
			t.Fatalf("%s after failed overwrite = (%q, %v), want precious-work", p, got, rerr)
		}
	}
	// Successful overwrite replaces notes.txt atomically without mutating alias.txt.
	if _, err := copyFileBetweenRootsBounded(srcRoot, "big.bin", dstRoot, "notes.txt", 0o600, 16); err != nil {
		t.Fatalf("atomic overwrite: %v", err)
	}
	if got, _ := os.ReadFile(existingPath); string(got) != "0123456789abcdef" {
		t.Fatalf("notes.txt = %q, want 0123456789abcdef", got)
	}
	if got, _ := os.ReadFile(aliasPath); string(got) != "precious-work" {
		t.Fatalf("alias.txt mutated through hard link: %q", got)
	}

	// Oversized copy with preserveInode=true must fail during staging before
	// touching the mounted inode or its contents.
	mountedPath := filepath.Join(dstDir, "mounted.txt")
	if err := os.WriteFile(mountedPath, []byte("keep-mounted"), 0o600); err != nil {
		t.Fatal(err)
	}
	mountedBefore, err := os.Stat(mountedPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := copyFileBetweenRootsOpts(srcRoot, "big.bin", dstRoot, "mounted.txt", 0o600, 8, true); !errors.Is(err, errCopyTooBig) {
		t.Fatalf("copyFileBetweenRootsOpts(preserveInode overflow) = %v, want errCopyTooBig", err)
	}
	mountedAfter, err := os.Stat(mountedPath)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(mountedBefore, mountedAfter) {
		t.Fatal("failed preserveInode copy replaced mounted inode")
	}
	if got, _ := os.ReadFile(mountedPath); string(got) != "keep-mounted" {
		t.Fatalf("mounted.txt after overflow = %q, want keep-mounted", got)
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
	if err := copyStageTreeToRoot(srcRoot, "ws", dstRoot, false); !isProtoErrorCode(err, "cp_too_big") {
		t.Fatalf("copyStageTreeToRoot over entry cap = %v, want cp_too_big", err)
	}

	maxStageCopyEntries = 100
	maxStageCopyBytes = 10
	if err := copyStageTreeToRoot(srcRoot, "ws", dstRoot, false); !isProtoErrorCode(err, "cp_too_big") {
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

// TestStageAndConversationWalkBounds verifies Agy #10 traversal caps.
func TestStageAndConversationWalkBounds(t *testing.T) {
	home := testhome.TempDir(t, "stgb-")
	stageDir := filepath.Join(home, "stage")
	dstDir := filepath.Join(home, "dst")
	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Build a directory chain deeper than maxStageCopyDepth.
	deep := filepath.Join(stageDir, "ws")
	for range maxStageCopyDepth + 3 {
		deep = filepath.Join(deep, "d")
	}
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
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

	err = copyStageTreeToRoot(srcRoot, "ws", dstRoot, false)
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "cp_too_big" {
		t.Fatalf("deep copyStageTreeToRoot = %v, want cp_too_big", err)
	}

	// Verify conversation walk counts directory entries toward maxConversationEntries.
	convStage := filepath.Join(home, "conv")
	if err := os.MkdirAll(filepath.Join(convStage, "c", ".claude", "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	cRoot, err := os.OpenRoot(convStage)
	if err != nil {
		t.Fatal(err)
	}
	defer cRoot.Close()
	budget := conversationCopyBudget{entries: maxConversationEntries - 1, maxBytes: 1 << 20}
	err = copyConversationWalk(cRoot, "c", dstRoot, "", []string{".claude"}, 0, &budget)
	if !errors.As(err, &pe) || pe.Code != "cp_too_big" {
		t.Fatalf("copyConversationWalk dir budget overflow = %v, want cp_too_big", err)
	}
}
