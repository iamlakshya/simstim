package microvm

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
)

func TestBuildVerifiedSpecRejectsNonPositiveSize(t *testing.T) {
	hex := strings.Repeat("a", 64)
	if spec, ok := BuildVerifiedSpec("VMM", hex, "", 0); ok || spec != nil {
		t.Fatalf("size=0 returned (%+v, %v), want (nil, false)", spec, ok)
	}
	if spec, ok := BuildVerifiedSpec("VMM", hex, "", -1); ok || spec != nil {
		t.Fatalf("size=-1 returned (%+v, %v), want (nil, false)", spec, ok)
	}
	spec, ok := BuildVerifiedSpec("VMM", hex, strings.Repeat("b", 64), 4096)
	if !ok || spec == nil || spec.Size != 4096 || spec.SHA256 != hex {
		t.Fatalf("valid BuildVerifiedSpec = (%+v, %v)", spec, ok)
	}
}

func TestReadToolsSidecarConfinedAndResolveToolsAsset(t *testing.T) {
	dir := t.TempDir()
	toolsPath := filepath.Join(dir, "tools.erofs")
	if err := os.WriteFile(toolsPath, []byte("tools"), 0o444); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(ToolsRecord{
		Path:       toolsPath,
		RootHash:   strings.Repeat("c", 64),
		DataBlocks: 16,
		FSType:     "erofs",
	})
	if err := os.WriteFile(toolsPath+".json", raw, 0o600); err != nil {
		t.Fatal(err)
	}
	dv, ok := ReadToolsSidecar(toolsPath)
	if !ok || dv.RootHash != strings.Repeat("c", 64) || dv.DataBlocks != 16 || dv.FSType != "erofs" {
		t.Fatalf("ReadToolsSidecar = (%+v, %v)", dv, ok)
	}

	// Inline metadata takes precedence over sidecar.
	inlineHash := strings.Repeat("d", 64)
	dv2, ok := ResolveToolsAsset(toolsPath, &api.RuntimeAsset{
		RootHash:   inlineHash,
		Salt:       ZeroSaltHex,
		DataBlocks: 32,
	})
	if !ok || dv2.RootHash != inlineHash || dv2.DataBlocks != 32 || dv2.Salt != ZeroSaltHex {
		t.Fatalf("ResolveToolsAsset inline = (%+v, %v)", dv2, ok)
	}

	// Oversized sidecar (>1 MiB) is rejected.
	bigTools := filepath.Join(dir, "big.erofs")
	if err := os.WriteFile(bigTools, []byte("tools"), 0o444); err != nil {
		t.Fatal(err)
	}
	bigJSON := append([]byte(`{"root_hash":"`+strings.Repeat("c", 64)+`","data_blocks":16,"path":"`), bytes.Repeat([]byte("a"), int(maxRuntimeMetadataBytes)+64)...)
	bigJSON = append(bigJSON, []byte(`"}`)...)
	if err := os.WriteFile(bigTools+".json", bigJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := ReadToolsSidecar(bigTools); ok {
		t.Fatal("ReadToolsSidecar accepted oversized metadata file")
	}
	if _, ok := loadVerifiedToolsRecord(bigTools, bigTools+".json", strings.Repeat("a", 64), ""); ok {
		t.Fatal("loadVerifiedToolsRecord accepted oversized metadata file")
	}

	if runtime.GOOS != "windows" {
		// Escaping sidecar symlink must be rejected by os.OpenRoot.
		outside := filepath.Join(t.TempDir(), "outside.json")
		if err := os.WriteFile(outside, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		escDir := t.TempDir()
		escTools := filepath.Join(escDir, "tools.erofs")
		if err := os.WriteFile(escTools, []byte("tools"), 0o444); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, escTools+".json"); err != nil {
			t.Fatal(err)
		}
		if _, ok := ReadToolsSidecar(escTools); ok {
			t.Fatal("ReadToolsSidecar accepted escaping symlink sidecar")
		}
	}
}

func TestResolveStoredLabelRejectsTraversalAndOversizedJSON(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	rtDir := paths.ArtefactsRuntimeDir()
	if err := os.MkdirAll(rtDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideLabel := filepath.Join(filepath.Dir(rtDir), "escaped.json")
	rec := api.StoredRuntimeLabel{
		Runtime: "escaped",
		Items:   []api.StoredRuntimeItem{{Name: "vmm", SHA256: strings.Repeat("a", 64), Size: 10}},
	}
	raw, _ := json.Marshal(rec)
	if err := os.WriteFile(outsideLabel, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// Traversal preferredLabel must never read outside ArtefactsRuntimeDir.
	if got, ok := ResolveStoredLabel("../escaped", func(r api.StoredRuntimeLabel, _ string) (string, bool) {
		return r.Runtime, true
	}); ok {
		t.Fatalf("ResolveStoredLabel(../escaped) escaped runtime dir and returned %q", got)
	}

	// Oversized label JSON must be rejected.
	oversizedPath := filepath.Join(rtDir, "huge.json")
	big := append([]byte(`{"runtime":"huge","kind":"`), bytes.Repeat([]byte("x"), int(maxRuntimeMetadataBytes)+128)...)
	big = append(big, []byte(`"}`)...)
	if err := os.WriteFile(oversizedPath, big, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := ReadStoredLabelJSON(oversizedPath); ok {
		t.Fatal("ReadStoredLabelJSON accepted oversized metadata file")
	}

	// Valid label inside ArtefactsRuntimeDir succeeds.
	validRec := api.StoredRuntimeLabel{
		Runtime: "valid-rt",
		Items:   []api.StoredRuntimeItem{{Name: "vmm", SHA256: strings.Repeat("b", 64), Size: 20}},
	}
	validRaw, _ := json.Marshal(validRec)
	if err := os.WriteFile(filepath.Join(rtDir, "valid-rt.json"), validRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	got, ok := ResolveStoredLabel("valid-rt", func(r api.StoredRuntimeLabel, _ string) (string, bool) {
		return r.Runtime, true
	})
	if !ok || got != "valid-rt" {
		t.Fatalf("ResolveStoredLabel(valid-rt) = (%q, %v), want (valid-rt, true)", got, ok)
	}
}
