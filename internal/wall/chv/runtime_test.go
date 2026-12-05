package chv

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

func TestResolveRuntimeBundleStoredLabel(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))

	if err := os.MkdirAll(paths.ArtefactsSHA256Dir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(paths.ArtefactsRuntimeDir(), 0o700); err != nil {
		t.Fatal(err)
	}

	writeArt := func(name, kind, payload string) api.RuntimeAsset {
		sum := sha256.Sum256([]byte(payload))
		h := hex.EncodeToString(sum[:])
		p := paths.ArtefactFile(h)
		if err := os.WriteFile(p, []byte(payload), 0o444); err != nil {
			t.Fatal(err)
		}
		return api.RuntimeAsset{
			Kind:   kind,
			Name:   name,
			Arch:   runtime.GOARCH,
			SHA256: h,
			Size:   int64(len(payload)),
		}
	}

	vmm := writeArt("cloud-hypervisor-"+runtime.GOARCH, "vmm", "vmm-bytes")
	rem := writeArt("ch-remote-"+runtime.GOARCH, "ch-remote", "rem-bytes")
	kern := writeArt("vmlinux-"+runtime.GOARCH, "kernel", "kern-bytes")
	tools := writeArt("tools-"+runtime.GOARCH+".erofs", "tools", "tools-bytes")
	toolsJSON, _ := json.Marshal(microvm.ToolsRecord{
		Path:       paths.ArtefactFile(tools.SHA256),
		RootHash:   strings.Repeat("b", 64),
		DataBlocks: 512,
	})
	if err := os.WriteFile(paths.ArtefactFile(tools.SHA256)+".json", toolsJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	rec := api.StoredRuntimeLabel{
		Runtime: RuntimeLabel,
		Items:   []api.RuntimeAsset{vmm, rem, kern, tools},
	}
	b, _ := json.Marshal(rec)
	if err := os.WriteFile(paths.RuntimeLabelFile(RuntimeLabel), b, 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := ResolveRuntimeBundle(RuntimeLabel)
	if err != nil {
		t.Fatalf("ResolveRuntimeBundle: %v", err)
	}
	if got.VMM != paths.ArtefactFile(vmm.SHA256) ||
		got.CHRemote != paths.ArtefactFile(rem.SHA256) ||
		got.Kernel != paths.ArtefactFile(kern.SHA256) ||
		got.Tools.Path != paths.ArtefactFile(tools.SHA256) ||
		got.Tools.DataBlocks != 512 {
		t.Fatalf("unexpected bundle: %+v", got)
	}
	if len(got.Files) != 4 {
		t.Fatalf("expected 4 referenced artefact files, got %v", got.Files)
	}
}

func TestResolveRuntimeBundleStoredLabelInlineToolsAndFSVerity(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))

	if err := os.MkdirAll(paths.ArtefactsSHA256Dir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(paths.ArtefactsRuntimeDir(), 0o700); err != nil {
		t.Fatal(err)
	}

	writeArt := func(name, kind, payload, fsv string) api.RuntimeAsset {
		sum := sha256.Sum256([]byte(payload))
		h := hex.EncodeToString(sum[:])
		if err := os.WriteFile(paths.ArtefactFile(h), []byte(payload), 0o444); err != nil {
			t.Fatal(err)
		}
		return api.RuntimeAsset{
			Kind:     kind,
			Name:     name,
			Arch:     runtime.GOARCH,
			SHA256:   h,
			FSVerity: fsv,
			Size:     int64(len(payload)),
		}
	}

	vmmFSV := strings.Repeat("1", 64)
	kernFSV := strings.Repeat("2", 64)
	vmm := writeArt("cloud-hypervisor", "vmm", "vmm-inline-bytes", vmmFSV)
	rem := writeArt("ch-remote", "vmm", "rem-inline-bytes", "")
	kern := writeArt("guest", "kernel", "kern-inline-bytes", kernFSV)
	tools := writeArt("tools", "tools", "tools-inline-bytes", "")
	tools.RootHash = strings.Repeat("c", 64)
	tools.DataBlocks = 256
	tools.Salt = microvm.ZeroSaltHex

	rec := api.StoredRuntimeLabel{
		Runtime: "2026.11.inline",
		Items:   []api.RuntimeAsset{vmm, rem, kern, tools},
	}
	b, _ := json.Marshal(rec)
	if err := os.WriteFile(paths.RuntimeLabelFile("2026.11.inline"), b, 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := ResolveRuntimeBundle("2026.11.inline")
	if err != nil {
		t.Fatalf("ResolveRuntimeBundle(inline): %v", err)
	}
	if got.VMMVerify == nil || got.VMMVerify.FSVerity != vmmFSV || got.VMMVerify.SHA256 != vmm.SHA256 || got.VMMVerify.Size != vmm.Size {
		t.Fatalf("VMMVerify = %+v", got.VMMVerify)
	}
	if got.KernelVerify == nil || got.KernelVerify.FSVerity != kernFSV || got.KernelVerify.SHA256 != kern.SHA256 || got.KernelVerify.Size != kern.Size {
		t.Fatalf("KernelVerify = %+v", got.KernelVerify)
	}
	if got.Tools.RootHash != tools.RootHash || got.Tools.DataBlocks != 256 || got.Tools.Path != paths.ArtefactFile(tools.SHA256) {
		t.Fatalf("Tools = %+v", got.Tools)
	}
}

func TestResolveRuntimeBundleRejectsZeroSizeInStoredLabel(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))

	if err := os.MkdirAll(paths.ArtefactsSHA256Dir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(paths.ArtefactsRuntimeDir(), 0o700); err != nil {
		t.Fatal(err)
	}

	writeArt := func(name, kind, payload string, size int64) api.RuntimeAsset {
		sum := sha256.Sum256([]byte(payload))
		h := hex.EncodeToString(sum[:])
		if err := os.WriteFile(paths.ArtefactFile(h), []byte(payload), 0o444); err != nil {
			t.Fatal(err)
		}
		return api.RuntimeAsset{
			Kind:   kind,
			Name:   name,
			Arch:   runtime.GOARCH,
			SHA256: h,
			Size:   size,
		}
	}

	vmm := writeArt("cloud-hypervisor", "vmm", "vmm-bytes", 0)
	rem := writeArt("ch-remote", "ch-remote", "rem-bytes", 9)
	kern := writeArt("vmlinux", "kernel", "kern-bytes", 10)
	tools := writeArt("tools", "tools", "tools-bytes", 11)
	tools.RootHash = strings.Repeat("c", 64)
	tools.DataBlocks = 16

	rec := api.StoredRuntimeLabel{
		Runtime: "2026.11.zerosize",
		Items:   []api.RuntimeAsset{vmm, rem, kern, tools},
	}
	b, _ := json.Marshal(rec)
	if err := os.WriteFile(paths.RuntimeLabelFile("2026.11.zerosize"), b, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, ok := bundleFromStoredLabel(rec, runtime.GOARCH); ok {
		t.Fatal("bundleFromStoredLabel accepted stored label with VMM Size == 0")
	}
	if _, err := ResolveRuntimeBundle("2026.11.zerosize"); err == nil {
		t.Fatal("ResolveRuntimeBundle accepted stored label with VMM Size == 0")
	}
}

func TestResolveRuntimeBundleForHelperMatchesUpgradedHelper(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	tmp := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))

	rp := DefaultRuntimePaths()
	if err := os.MkdirAll(rp.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Install VMM, ch-remote and kernel with NO legacy tools.erofs in rp.Dir.
	for _, p := range []string{rp.VMM, rp.CHRemote, rp.Kernel} {
		if err := os.WriteFile(p, []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	helperA := filepath.Join(tmp, "helper-a")
	helperB := filepath.Join(tmp, "helper-b")
	if err := os.WriteFile(helperA, []byte("#!/bin/sh\necho A\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(helperB, []byte("#!/bin/sh\necho B\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	bA, err := ResolveRuntimeBundleForHelper(ctx, "", helperA)
	if err != nil {
		t.Fatalf("ResolveRuntimeBundleForHelper(A): %v", err)
	}
	shaA, _ := microvm.FileSHA256(helperA)
	if want := microvm.ToolsImagePath(paths.ToolsImagesDir(), shaA); bA.Tools.Path != want {
		t.Fatalf("bA.Tools.Path = %q, want %q", bA.Tools.Path, want)
	}

	bB, err := ResolveRuntimeBundleForHelper(ctx, "", helperB)
	if err != nil {
		t.Fatalf("ResolveRuntimeBundleForHelper(B): %v", err)
	}
	shaB, _ := microvm.FileSHA256(helperB)
	if want := microvm.ToolsImagePath(paths.ToolsImagesDir(), shaB); bB.Tools.Path != want {
		t.Fatalf("bB.Tools.Path = %q, want %q", bB.Tools.Path, want)
	}
	if bB.Tools.RootHash == bA.Tools.RootHash {
		t.Fatalf("expected distinct tools images after helper upgrade")
	}
}

func TestResolveRuntimeBundleRejectsPathTraversalLabel(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))

	escapeDir := filepath.Join(filepath.Dir(paths.ArtefactsRuntimeDir()), "escape")
	if err := os.MkdirAll(escapeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rp := RuntimePathsIn(escapeDir)
	for _, p := range []string{rp.VMM, rp.CHRemote, rp.Kernel} {
		if err := os.WriteFile(p, []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ResolveRuntimeBundle("../escape"); err == nil {
		t.Fatal("ResolveRuntimeBundle accepted traversal label \"../escape\"")
	}
}
