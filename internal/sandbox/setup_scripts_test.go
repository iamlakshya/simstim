package sandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestInspectSetupScriptsAndVerifySHA256(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix executable bits are not tracked on Windows")
	}
	dir := t.TempDir()
	if got := InspectSetupScripts(dir, dir); got != nil {
		t.Fatalf("empty dir: got %+v, want nil", got)
	}

	// Non-executable setup script is ignored.
	setupPath := filepath.Join(dir, SetupScriptRel("setup"))
	if err := os.MkdirAll(filepath.Dir(setupPath), 0o755); err != nil {
		t.Fatal(err)
	}
	body := []byte("#!/bin/sh\necho hi\n")
	if err := os.WriteFile(setupPath, body, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := InspectSetupScripts(dir, dir); got != nil {
		t.Fatalf("non-executable script: got %+v, want nil", got)
	}

	// Make setup executable and verify hash matches ComputeSetupHashV2.
	if err := os.Chmod(setupPath, 0o755); err != nil {
		t.Fatal(err)
	}
	got := InspectSetupScripts("/repo/app", dir)
	if got == nil {
		t.Fatal("expected RepoSetupScripts, got nil")
	}
	rawSum := sha256.Sum256(body)
	wantSetupHex := hex.EncodeToString(rawSum[:])
	wantV2 := ComputeSetupHashV2(wantSetupHex, "", "")
	if got.Repo != "/repo/app" || !got.HasSetup || got.HasResume || got.HasStop ||
		got.SetupSHA256 != wantSetupHex || got.Hash != wantV2 || got.ErrorCode != "" {
		t.Fatalf("InspectSetupScripts = %+v, want setup=%s hash=%s", got, wantSetupHex, wantV2)
	}

	// VerifyScriptSHA256 passes on exact match and rejects modified bytes.
	if err := VerifyScriptSHA256(dir, SetupScriptRel("setup"), wantSetupHex); err != nil {
		t.Fatalf("VerifyScriptSHA256 valid: %v", err)
	}
	if err := os.WriteFile(setupPath, []byte("#!/bin/sh\necho tampered\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := VerifyScriptSHA256(dir, SetupScriptRel("setup"), wantSetupHex); err == nil {
		t.Fatal("VerifyScriptSHA256 accepted modified script")
	}

	// Non-executable fails VerifyScriptSHA256 too.
	if err := os.WriteFile(setupPath, body, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(setupPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := VerifyScriptSHA256(dir, SetupScriptRel("setup"), wantSetupHex); err == nil {
		t.Fatal("VerifyScriptSHA256 accepted non-executable script")
	}
}

func TestInspectSetupScriptsEscapingSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks and Unix executable bits are not tested on Windows")
	}
	parent := t.TempDir()
	outside := filepath.Join(parent, "outside.sh")
	if err := os.WriteFile(outside, []byte("#!/bin/sh\necho outside\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(parent, "repo")
	setupPath := filepath.Join(repo, SetupScriptRel("setup"))
	if err := os.MkdirAll(filepath.Dir(setupPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, setupPath); err != nil {
		t.Fatal(err)
	}
	got := InspectSetupScripts(repo, repo)
	if got == nil || got.ErrorCode != api.CodeSetupOutside {
		t.Fatalf("escaping symlink = %+v, want ErrorCode=%s", got, api.CodeSetupOutside)
	}
}

func TestInspectAndVerifyRejectOversizedSetupScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix executable bits are not tracked on Windows")
	}
	dir := t.TempDir()
	setupPath := filepath.Join(dir, SetupScriptRel("setup"))
	if err := os.MkdirAll(filepath.Dir(setupPath), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(setupPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxSetupScriptBytes + 4096); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	if _, serr := InspectScripts(dir); serr == nil || serr.Outside {
		t.Fatalf("InspectScripts on oversized script = %+v, want unreadable error", serr)
	}
	got := InspectSetupScripts(dir, dir)
	if got == nil || got.ErrorCode != api.CodeSetupUnreadable {
		t.Fatalf("InspectSetupScripts on oversized script = %+v, want ErrorCode=%s", got, api.CodeSetupUnreadable)
	}
	if err := VerifyScriptSHA256(dir, SetupScriptRel("setup"), "0000"); err == nil {
		t.Fatal("VerifyScriptSHA256 accepted oversized script")
	}
}
