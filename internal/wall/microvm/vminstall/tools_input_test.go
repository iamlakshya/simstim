package vminstall

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

func TestBuildAndEnsureToolsDefaultVTNameValidateNameAndCachePolicy(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	root := t.TempDir()
	helper := filepath.Join(root, brand.HostBinary)
	vt := filepath.Join(root, "custom-vt")
	helperBytes := []byte("#!/bin/sh\necho helper\n")
	vtBytes := []byte("#!/bin/sh\necho vt\n")
	if err := os.WriteFile(helper, helperBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vt, vtBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// BuildToolsImage and EnsureToolsImage default VTName to brand.VTBinary when ShadowVT is set.
	outBuild := filepath.Join(root, "direct.erofs")
	recBuild, err := BuildToolsImage(ctx, helper, outBuild, ToolsBuildOptions{
		AllowExt4Fallback: true,
		ShadowVT:          vt,
	})
	if err != nil {
		t.Fatalf("BuildToolsImage(default VTName): %v", err)
	}
	if recBuild.ShadowVTSHA256 != sha256HexBytes(vtBytes) || recBuild.VTName != brand.VTBinary {
		t.Fatalf("BuildToolsImage record = %+v, want ShadowVTSHA256=%s VTName=%s", recBuild, sha256HexBytes(vtBytes), brand.VTBinary)
	}

	outEnsure := filepath.Join(root, "fixed.erofs")
	recEnsure, err := EnsureToolsImage(ctx, helper, outEnsure, ToolsBuildOptions{
		AllowExt4Fallback: true,
		ShadowVT:          vt,
		Epoch:             100,
	})
	if err != nil {
		t.Fatalf("EnsureToolsImage(default VTName): %v", err)
	}
	if recEnsure.ShadowVTSHA256 != sha256HexBytes(vtBytes) || recEnsure.VTName != brand.VTBinary || recEnsure.Epoch != 100 {
		t.Fatalf("EnsureToolsImage record = %+v", recEnsure)
	}

	// Changing Epoch or VTName on fixed-path EnsureToolsImage must miss cache and rebuild.
	recNewEpoch, err := EnsureToolsImage(ctx, helper, outEnsure, ToolsBuildOptions{
		AllowExt4Fallback: true,
		ShadowVT:          vt,
		Epoch:             200,
	})
	if err != nil {
		t.Fatalf("EnsureToolsImage(epoch=200): %v", err)
	}
	if recNewEpoch.Epoch != 200 || recNewEpoch.RootHash == recEnsure.RootHash {
		t.Fatalf("fixed-path epoch change reused stale cache: old=%+v new=%+v", recEnsure, recNewEpoch)
	}

	// An ext4 fallback image must NOT satisfy an EROFS-only request (AllowExt4Fallback=false).
	if _, err := EnsureToolsImage(ctx, helper, outEnsure, ToolsBuildOptions{
		AllowExt4Fallback: false,
		ShadowVT:          vt,
		Epoch:             200,
	}); err == nil || !strings.Contains(err.Error(), "mkfs.erofs") {
		t.Fatalf("EnsureToolsImage(EROFS-only on cached ext4) = %v, want mkfs.erofs error (cache miss)", err)
	}

	// Poisoned sidecar (invalid fs_type, invalid salt, or nonzero salt that
	// does not match VerifyRawVerity's zero salt) must miss cache and trigger rebuild.
	for _, tc := range []struct {
		name   string
		mutate func(*microvm.ToolsRecord)
	}{
		{"invalid_fs_type", func(r *microvm.ToolsRecord) { r.FSType = "xfs" }},
		{"invalid_salt", func(r *microvm.ToolsRecord) { r.Salt = "not-valid-hex" }},
		{"nonzero_salt", func(r *microvm.ToolsRecord) { r.Salt = strings.Repeat("a", 64) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			badRec := recNewEpoch
			tc.mutate(&badRec)
			raw, _ := json.Marshal(badRec)
			if err := os.WriteFile(outEnsure+".json", raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, ok := loadVerifiedToolsRecord(outEnsure, outEnsure+".json", badRec.HelperSHA256, badRec.ShadowVTSHA256, ToolsBuildOptions{
				AllowExt4Fallback: true,
				ShadowVT:          vt,
				VTName:            brand.VTBinary,
				Epoch:             200,
			}); ok {
				t.Fatalf("loadVerifiedToolsRecord accepted poisoned sidecar (%s)", tc.name)
			}
			rebuilt, err := EnsureToolsImage(ctx, helper, outEnsure, ToolsBuildOptions{
				AllowExt4Fallback: true,
				ShadowVT:          vt,
				Epoch:             200,
			})
			if err != nil {
				t.Fatalf("EnsureToolsImage rebuild after %s: %v", tc.name, err)
			}
			if err := microvm.ValidateVerityDisk("tools", rebuilt.DiskVerity()); err != nil {
				t.Fatalf("rebuilt record failed ValidateVerityDisk: %v", err)
			}
			if rebuilt.Salt != microvm.ZeroSaltHex {
				t.Fatalf("rebuilt record salt = %q, want %q", rebuilt.Salt, microvm.ZeroSaltHex)
			}
		})
	}

	// An older sidecar with an empty salt defaults to zero salt and stays valid.
	emptySaltRec := recNewEpoch
	emptySaltRec.Salt = ""
	rawEmptySalt, _ := json.Marshal(emptySaltRec)
	if err := os.WriteFile(outEnsure+".json", rawEmptySalt, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := loadVerifiedToolsRecord(outEnsure, outEnsure+".json", emptySaltRec.HelperSHA256, emptySaltRec.ShadowVTSHA256, ToolsBuildOptions{
		AllowExt4Fallback: true,
		ShadowVT:          vt,
		VTName:            brand.VTBinary,
		Epoch:             200,
	}); !ok {
		t.Fatal("loadVerifiedToolsRecord rejected sidecar with empty salt")
	}

	// Invalid VTName (traversal or separator) must be rejected by all public entry points.
	for _, badName := range []string{"../evil", "sub/vt", ".", ".."} {
		opts := ToolsBuildOptions{AllowExt4Fallback: true, ShadowVT: vt, VTName: badName}
		if _, err := BuildToolsImage(ctx, helper, filepath.Join(root, "bad.erofs"), opts); err == nil {
			t.Errorf("BuildToolsImage accepted invalid VTName %q", badName)
		}
		if _, err := EnsureToolsImage(ctx, helper, filepath.Join(root, "bad.erofs"), opts); err == nil {
			t.Errorf("EnsureToolsImage accepted invalid VTName %q", badName)
		}
		opts.Dir = filepath.Join(root, "tools")
		if _, err := EnsureToolsImageForHelper(ctx, helper, opts); err == nil {
			t.Errorf("EnsureToolsImageForHelper accepted invalid VTName %q", badName)
		}
	}
}

func TestEnsureToolsImageRefusesPublicationWhenSourceChangesBeforeBuild(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	root := t.TempDir()
	toolsDir := filepath.Join(root, "tools")
	helper := filepath.Join(root, brand.HostBinary)
	bytesA := []byte("#!/bin/sh\necho helper-A\n")
	bytesB := []byte("#!/bin/sh\necho helper-B-swapped\n")
	if err := os.WriteFile(helper, bytesA, 0o755); err != nil {
		t.Fatal(err)
	}
	shaA := sha256HexBytes(bytesA)
	wantPathA := microvm.ToolsImagePath(toolsDir, shaA)

	origHook := beforeBuildToolsHook
	beforeBuildToolsHook = func(string) {
		_ = os.WriteFile(helper, bytesB, 0o755)
	}
	t.Cleanup(func() { beforeBuildToolsHook = origHook })

	_, err := EnsureToolsImageForHelper(context.Background(), helper, ToolsBuildOptions{
		Dir:               toolsDir,
		AllowExt4Fallback: true,
		NoAutoShadowVT:    true,
	})
	if err == nil || !strings.Contains(err.Error(), "changed while preparing") {
		t.Fatalf("EnsureToolsImageForHelper on swapped helper = %v, want changed-while-preparing error", err)
	}
	if _, serr := os.Stat(wantPathA); !os.IsNotExist(serr) {
		t.Fatalf("mismatched tools image was published at %s", wantPathA)
	}
	if _, serr := os.Stat(wantPathA + ".json"); !os.IsNotExist(serr) {
		t.Fatalf("mismatched tools sidecar was published at %s.json", wantPathA)
	}
}
