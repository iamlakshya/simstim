package host

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func writeTestTarGz(t *testing.T, path string, write func(tw *tar.Writer)) {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	write(tw)
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestExtractNPMTarballHonoursCancelStreamCapAndRootPAXEntryCount(t *testing.T) {
	// 1. Cancelled context aborts extraction cleanly.
	goodArchive := filepath.Join(t.TempDir(), "good.tgz")
	writeTestTarGz(t, goodArchive, func(tw *tar.Writer) {
		body := []byte("console.log('ok')\n")
		_ = tw.WriteHeader(&tar.Header{Name: "package/index.js", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(body)
	})
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := extractNPMTarball(canceled, goodArchive, t.TempDir()); !errors.Is(err, context.Canceled) {
		t.Fatalf("extractNPMTarball(canceled) = %v, want context.Canceled", err)
	}

	// 2. Decompressed stream ceiling stops oversized tar streams with runtime_too_big.
	oldStream := maxTarGzStreamBytes
	t.Cleanup(func() { maxTarGzStreamBytes = oldStream })
	maxTarGzStreamBytes = 1024
	bigArchive := filepath.Join(t.TempDir(), "big.tgz")
	writeTestTarGz(t, bigArchive, func(tw *tar.Writer) {
		body := bytes.Repeat([]byte("a"), 2048)
		_ = tw.WriteHeader(&tar.Header{Name: "package/big.js", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(body)
	})
	if err := extractNPMTarball(context.Background(), bigArchive, t.TempDir()); !isProtoErrorCode(err, "runtime_too_big") {
		t.Fatalf("extractNPMTarball(over stream cap) = %v, want runtime_too_big", err)
	}
	maxTarGzStreamBytes = oldStream

	// 3. Repeated "package" root entries count against maxExtractedAgentFiles.
	oldFiles := maxExtractedAgentFiles
	t.Cleanup(func() { maxExtractedAgentFiles = oldFiles })
	maxExtractedAgentFiles = 3
	rootSpam := filepath.Join(t.TempDir(), "roots.tgz")
	writeTestTarGz(t, rootSpam, func(tw *tar.Writer) {
		for range 5 {
			_ = tw.WriteHeader(&tar.Header{Name: "package", Typeflag: tar.TypeDir, Mode: 0o755})
		}
	})
	if err := extractNPMTarball(context.Background(), rootSpam, t.TempDir()); !isProtoErrorCode(err, "runtime_too_big") {
		t.Fatalf("extractNPMTarball(root spam) = %v, want runtime_too_big", err)
	}
	maxExtractedAgentFiles = oldFiles

	// 4. Non-directory "package" root entry is rejected as digest_mismatch.
	badRoot := filepath.Join(t.TempDir(), "badroot.tgz")
	writeTestTarGz(t, badRoot, func(tw *tar.Writer) {
		body := []byte("payload")
		_ = tw.WriteHeader(&tar.Header{Name: "package", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))})
		_, _ = tw.Write(body)
	})
	if err := extractNPMTarball(context.Background(), badRoot, t.TempDir()); !isProtoErrorCode(err, "digest_mismatch") {
		t.Fatalf("extractNPMTarball(non-dir package root) = %v, want digest_mismatch", err)
	}
}

func TestHashExtractedTreeAndReadExtractMetaEnforceBounds(t *testing.T) {
	// 1. hashExtractedTree enforces entry count and byte ceilings.
	oldFiles, oldBytes := maxExtractedAgentFiles, maxExtractedAgentBytes
	t.Cleanup(func() {
		maxExtractedAgentFiles = oldFiles
		maxExtractedAgentBytes = oldBytes
	})

	dir := t.TempDir()
	for i := range 5 {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%d.txt", i)), []byte("0123456789"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	maxExtractedAgentFiles = 3
	if _, err := hashExtractedTree(dir); err == nil || !strings.Contains(err.Error(), "maximum entry count") {
		t.Fatalf("hashExtractedTree(over entry cap) = %v, want entry count error", err)
	}
	maxExtractedAgentFiles = oldFiles

	maxExtractedAgentBytes = 15
	if _, err := hashExtractedTree(dir); err == nil || !strings.Contains(err.Error(), "maximum byte limit") {
		t.Fatalf("hashExtractedTree(over byte cap) = %v, want byte limit error", err)
	}
	maxExtractedAgentBytes = oldBytes

	// 2. readExtractMeta rejects oversized .verified.json via strict bounded read.
	metaDir := t.TempDir()
	bigMeta := append([]byte(`{"kind":"claude","pad":"`), bytes.Repeat([]byte("x"), int(maxHostMetaBytes)+32)...)
	bigMeta = append(bigMeta, []byte(`"}`)...)
	if err := os.WriteFile(filepath.Join(metaDir, agentMetaFileName), bigMeta, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := readExtractMeta(metaDir); ok {
		t.Fatal("readExtractMeta accepted oversized .verified.json")
	}
}

func TestPinnedAgentSourcesAndPickAgentUseAgentTable(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", filepath.Join(t.TempDir(), "data"))
	sources, err := PinnedAgentSources(context.Background(), runtime.GOARCH, agents.DefaultShell())
	if err != nil {
		t.Fatalf("PinnedAgentSources(DefaultShell) = %v, want nil", err)
	}
	if len(sources) != 0 {
		t.Fatalf("PinnedAgentSources(DefaultShell) = %+v, want empty", sources)
	}

	argv, kind, ag, _, err := pickAgent(NewArgs{})
	if err != nil {
		t.Fatalf("pickAgent(empty) = %v", err)
	}
	if kind != agents.DefaultShell() || !ag.IsShell || len(argv) == 0 {
		t.Fatalf("pickAgent(empty) = (argv=%v, kind=%q, isShell=%v), want default shell", argv, kind, ag.IsShell)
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

	// 3. Directory entries count toward maxExtractedAgentFiles via supply.ExtractTarGzDir.
	oldMaxFiles := maxExtractedAgentFiles
	maxExtractedAgentFiles = 2
	t.Cleanup(func() { maxExtractedAgentFiles = oldMaxFiles })
	dirTar := filepath.Join(home, "dirs.tgz")
	writeTestTarGz(t, dirTar, func(tw *tar.Writer) {
		for i := range 3 {
			_ = tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("package/dir%d", i), Typeflag: tar.TypeDir, Mode: 0o755})
		}
	})
	npmRootDir := filepath.Join(home, "npm")
	if err := os.MkdirAll(npmRootDir, 0o700); err != nil {
		t.Fatal(err)
	}
	err := extractNPMTarball(context.Background(), dirTar, npmRootDir)
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "runtime_too_big" {
		t.Fatalf("extractNPMTarball(dir over limit) = %v, want runtime_too_big", err)
	}
}
