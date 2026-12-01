package host

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

// TestSaveMirrorHomeFilesAtomicAndRefreshMirrorRefusesAlive verifies Agy #10,
// Codex #11, and Codex #12.
func TestSaveMirrorHomeFilesAtomicAndRefreshMirrorRefusesAlive(t *testing.T) {
	home := testhome.TempDir(t, "mirh-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	const id = "mirh2345"
	m := &Manifest{
		Schema: 1,
		ID:     id,
		Name:   "mirror-safe",
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: api.LevelProcess},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	// 1. Save valid TOML settings, then attempt an update with broken TOML:
	// prior valid settings must remain intact on disk.
	if _, err := saveMirrorHomeFiles(id, []api.HomeFile{
		{RelPath: ".codex/config.toml", Data: []byte("model = \"o3\"\n")},
	}, nil); err != nil {
		t.Fatalf("initial saveMirrorHomeFiles: %v", err)
	}
	if _, err := saveMirrorHomeFiles(id, []api.HomeFile{
		{RelPath: ".codex/config.toml", Data: []byte("[broken toml")},
	}, nil); err == nil {
		t.Fatal("expected malformed TOML to fail saveMirrorHomeFiles")
	}
	loaded, err := LoadMirrorHomeFiles(id)
	if err != nil || len(loaded) != 1 || !strings.Contains(string(loaded[0].Data), `model = "o3"`) {
		t.Fatalf("existing mirrored settings damaged after rejected update: %+v (%v)", loaded, err)
	}

	// 2. RefreshMirror refuses while session socket is alive (Codex #11).
	sock := paths.Socket(id)
	if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	err = RefreshMirror(api.MirrorRefreshArgs{
		ID:          id,
		GitUserName: "Should Not Apply",
	})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "agent_running" {
		t.Fatalf("RefreshMirror while alive = %v, want agent_running", err)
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

	err = copyStageTreeToRoot(srcRoot, "ws", dstRoot, "", false)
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

// TestParseGitBundleHeadStrictAndMicroVMSymlinkCheck verifies Agy #11.
func TestParseGitBundleHeadStrictAndMicroVMSymlinkCheck(t *testing.T) {
	home := testhome.TempDir(t, "bndl-")
	oidOther := strings.Repeat("a", 40)
	oidMain := strings.Repeat("b", 40)

	// 1. Missing requested branch must return an error instead of returning an unrelated ref.
	bundleContent := "# v2 git bundle\n" + oidOther + " refs/heads/other\n\n"
	if err := os.WriteFile(filepath.Join(home, "repo.bundle"), []byte(bundleContent), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if got, err := parseGitBundleHeadFromRoot(root, "repo.bundle", "main", false); err == nil {
		t.Fatalf("parseGitBundleHeadFromRoot(missing main) = %q, want error", got)
	}

	// 2. Oversized header (>64 KiB without blank terminator) fails cleanly.
	var big strings.Builder
	big.WriteString("# v2 git bundle\n")
	for i := range 1500 {
		big.WriteString(oidOther)
		big.WriteString(" refs/tags/tag-with-a-very-long-name-")
		big.WriteString(strings.Repeat("x", 20))
		big.WriteString(string(rune('a' + (i % 26))))
		big.WriteByte('\n')
	}
	big.WriteString(oidMain + " refs/heads/main\n\n")
	if err := os.WriteFile(filepath.Join(home, "huge.bundle"), []byte(big.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := parseGitBundleHeadFromRoot(root, "huge.bundle", "main", false); err == nil {
		t.Fatalf("parseGitBundleHeadFromRoot(oversized) = %q, want error", got)
	}

	// 3. seedMicroVMWorkspaceCopy rejects a symlink at ws.StageRel.
	stageDir := filepath.Join(home, "stage")
	realDir := filepath.Join(home, "real")
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realDir, filepath.Join(stageDir, "wslink")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	err = seedMicroVMWorkspaceCopy(&Manifest{ID: "mvws2345"}, stageDir, filepath.Join(home, "work"), &api.WorkspaceCopySpec{StageRel: "wslink"})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "upload" {
		t.Fatalf("seedMicroVMWorkspaceCopy(symlink) = %v, want upload error", err)
	}
}

// TestPinnedAgentsAtomicSwapCancellationAndDirCount verifies Agy #12.
func TestPinnedAgentsAtomicSwapCancellationAndDirCount(t *testing.T) {
	home := testhome.TempDir(t, "pina-")

	// 1. installExtractedDir restores existing targetDir if rename fails.
	targetDir := filepath.Join(home, "agent-v1")
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(targetDir, "orig.txt")
	if err := os.WriteFile(marker, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Passing a missing tmpDir causes os.Rename(tmpDir, targetDir) to fail;
	// backup must be restored back to targetDir.
	if err := installExtractedDir(filepath.Join(home, "missing-tmp"), targetDir); err == nil {
		t.Fatal("expected installExtractedDir(missing tmp) to fail")
	}
	if b, err := os.ReadFile(marker); err != nil || string(b) != "keep" {
		t.Fatalf("existing targetDir was not rolled back on rename failure: (%q, %v)", b, err)
	}

	// 2. extractTarGzMember honours context cancellation.
	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	tw := tar.NewWriter(gzw)
	_ = tw.WriteHeader(&tar.Header{Name: "bin/tool", Mode: 0o755, Size: 2, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("hi"))
	_ = tw.Close()
	_ = gzw.Close()
	tgz := filepath.Join(home, "tool.tar.gz")
	if err := os.WriteFile(tgz, gzBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := extractTarGzMember(ctx, tgz, "bin/tool", filepath.Join(home, "out")); !errors.Is(err, context.Canceled) {
		t.Fatalf("extractTarGzMember(canceled) = %v, want context.Canceled", err)
	}

	// 3. extractNPMTarEntry counts TypeDir entries toward maxExtractedAgentFiles.
	npmRootDir := filepath.Join(home, "npm")
	if err := os.MkdirAll(npmRootDir, 0o700); err != nil {
		t.Fatal(err)
	}
	npmRoot, err := os.OpenRoot(npmRootDir)
	if err != nil {
		t.Fatal(err)
	}
	defer npmRoot.Close()
	count := maxExtractedAgentFiles
	var total int64
	err = extractNPMTarEntry(npmRoot, tar.NewReader(bytes.NewReader(nil)), &tar.Header{
		Name:     "package/dir1",
		Typeflag: tar.TypeDir,
	}, &count, &total)
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "runtime_too_big" {
		t.Fatalf("extractNPMTarEntry(dir over limit) = %v, want runtime_too_big", err)
	}
}

// TestCheckNewSessionArgsValidatesSandboxEnv verifies Agy #15.
func TestCheckNewSessionArgsValidatesSandboxEnv(t *testing.T) {
	if err := checkNewSessionArgs(NewArgs{
		SandboxEnv: map[string]string{"BAD=KEY": "1"},
	}); err == nil {
		t.Fatal("checkNewSessionArgs accepted invalid SandboxEnv key with '='")
	}
	if err := checkNewSessionArgs(NewArgs{
		SandboxEnv: map[string]string{"GOOD_KEY": "has\x00nul"},
	}); err == nil {
		t.Fatal("checkNewSessionArgs accepted SandboxEnv value with NUL byte")
	}
	if err := checkNewSessionArgs(NewArgs{
		SandboxEnv: map[string]string{"GOOD_KEY": "ok"},
	}); err != nil {
		t.Fatalf("checkNewSessionArgs rejected valid SandboxEnv: %v", err)
	}
}
