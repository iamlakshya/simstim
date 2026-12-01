package microvm

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestSessionIDFromOpenArg(t *testing.T) {
	if got, err := SessionIDFromOpenArg("chv", "abc12345"); err != nil || got != "abc12345" {
		t.Fatalf("bare ID = (%q, %v), want abc12345", got, err)
	}
	if got, err := SessionIDFromOpenArg("chv", "/var/lib/state/sessions/abc12345/"); err != nil || got != "abc12345" {
		t.Fatalf("sessionDir = (%q, %v), want abc12345", got, err)
	}
	for _, bad := range []string{"", "   ", ".", "..", "/"} {
		if _, err := SessionIDFromOpenArg("chv", bad); err == nil {
			t.Errorf("SessionIDFromOpenArg(%q) succeeded, want error", bad)
		}
	}
}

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
