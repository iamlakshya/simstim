package sandbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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

func TestInspectSetupScriptsUnreadableAndLoop(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permissions and symlinks are not tested on Windows")
	}

	t.Run("unreadable directory", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores directory mode 0000")
		}
		repo := t.TempDir()
		setupPath := filepath.Join(repo, SetupScriptRel("setup"))
		dotDir := filepath.Dir(setupPath)
		if err := os.MkdirAll(dotDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(setupPath, []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dotDir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dotDir, 0o755) })

		got := InspectSetupScripts(repo, repo)
		if got == nil || got.ErrorCode != api.CodeSetupUnreadable {
			t.Fatalf("unreadable dir = %+v, want ErrorCode=%s", got, api.CodeSetupUnreadable)
		}
	})

	t.Run("symlink loop", func(t *testing.T) {
		repo := t.TempDir()
		setupPath := filepath.Join(repo, SetupScriptRel("setup"))
		if err := os.MkdirAll(filepath.Dir(setupPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("setup", setupPath); err != nil {
			t.Fatal(err)
		}
		got := InspectSetupScripts(repo, repo)
		if got == nil || got.ErrorCode != api.CodeSetupUnreadable {
			t.Fatalf("symlink loop = %+v, want ErrorCode=%s", got, api.CodeSetupUnreadable)
		}
	})
}

func TestInspectAndVerifyRejectOversizedSetupScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix executable bits are not tracked on Windows")
	}
	repo := t.TempDir()
	setupPath := filepath.Join(repo, SetupScriptRel("setup"))
	if err := os.MkdirAll(filepath.Dir(setupPath), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(setupPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	// Sparse file just over 1 MiB.
	if err := f.Truncate(MaxSetupScriptBytes + 1); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	if _, serr := InspectScripts(repo); serr == nil || serr.Outside || !errors.Is(serr, errSetupScriptTooLarge) {
		t.Fatalf("InspectScripts on oversized script = %+v, want errSetupScriptTooLarge", serr)
	}
	got := InspectSetupScripts(repo, repo)
	if got == nil || got.ErrorCode != api.CodeSetupUnreadable || !strings.Contains(got.ErrorMessage, "1 MiB") {
		t.Fatalf("oversized InspectSetupScripts = %+v, want ErrorCode=%s mentioning 1 MiB", got, api.CodeSetupUnreadable)
	}
	// Pass the exact SHA-256 of the oversized file so VerifyScriptSHA256 must
	// reject on size rather than digest mismatch.
	sum := sha256.Sum256(make([]byte, MaxSetupScriptBytes+1))
	wantHex := hex.EncodeToString(sum[:])
	if err := VerifyScriptSHA256(repo, SetupScriptRel("setup"), wantHex); !errors.Is(err, errSetupScriptTooLarge) {
		t.Fatalf("VerifyScriptSHA256 oversized = %v, want errSetupScriptTooLarge", err)
	}

	// Streaming helper rejects readers that exceed limit even without Stat size.
	if _, err := hashBoundedScript(context.Background(), bytes.NewReader(make([]byte, MaxSetupScriptBytes+1)), MaxSetupScriptBytes); !errors.Is(err, errSetupScriptTooLarge) {
		t.Fatalf("hashBoundedScript oversized = %v, want errSetupScriptTooLarge", err)
	}
}

func TestSetupScriptContextCancellation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix executable bits are not tracked on Windows")
	}
	repo := t.TempDir()
	setupPath := filepath.Join(repo, SetupScriptRel("setup"))
	if err := os.MkdirAll(filepath.Dir(setupPath), 0o755); err != nil {
		t.Fatal(err)
	}
	body := []byte("#!/bin/sh\necho hi\n")
	if err := os.WriteFile(setupPath, body, 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	wantHex := hex.EncodeToString(sum[:])

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if got := InspectSetupScriptsContext(ctx, repo, repo); got == nil || got.ErrorCode != api.CodeSetupUnreadable {
		t.Fatalf("cancelled InspectSetupScriptsContext = %+v, want ErrorCode=%s", got, api.CodeSetupUnreadable)
	}
	if err := VerifyScriptSHA256Context(ctx, repo, SetupScriptRel("setup"), wantHex); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled VerifyScriptSHA256Context = %v, want context.Canceled", err)
	}
}
