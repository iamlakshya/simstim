package gvisor

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wallpins"
)

func buildTestTarBZ2(t *testing.T, files map[string][]byte) (path string, sum string, size int64) {
	t.Helper()
	bzip2Bin, err := exec.LookPath("bzip2")
	if err != nil {
		t.Skip("bzip2 binary not available")
	}
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	for name, body := range files {
		hdr := &tar.Header{
			Name:     name,
			Mode:     0o755,
			Size:     int64(len(body)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(bzip2Bin, "-c")
	cmd.Stdin = &tarBuf
	compressed, err := cmd.Output()
	if err != nil {
		t.Fatalf("bzip2 compress: %v", err)
	}
	outPath := filepath.Join(t.TempDir(), "gvisor.tar.bz2")
	if err := os.WriteFile(outPath, compressed, 0o600); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(compressed)
	return outPath, hex.EncodeToString(h[:]), int64(len(compressed))
}

func makeTestPinAndTarball(t *testing.T) (tarPath string, pin RuntimePin) {
	t.Helper()
	files := make(map[string][]byte)
	digests := make(map[string]string)
	for _, rel := range wallpins.GVisorRequiredBinaries() {
		body := []byte("fake-gvisor-binary:" + rel + "\n")
		files[rel] = body
		h := sha256.Sum256(body)
		digests[rel] = hex.EncodeToString(h[:])
	}
	tarPath, tarSHA, tarSize := buildTestTarBZ2(t, files)
	pin = RuntimePin{
		Arch:          "amd64",
		UpstreamArch:  "x86_64",
		Release:       PinnedRelease,
		TarballSHA256: tarSHA,
		TarballSize:   tarSize,
		Binaries:      digests,
	}
	return tarPath, pin
}

func TestVerifyRuntimeDirWrapsErrDigestMismatchAndProbeUsesSentinel(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "runsc"), []byte("tampered"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := VerifyRuntimeDir(dir, "amd64")
	if !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("VerifyRuntimeDir err = %v, want errors.Is(_, ErrDigestMismatch)", err)
	}

	p := ProbeWith(context.Background(), ProbeDeps{
		GOOS:          "linux",
		GOARCH:        "amd64",
		KernelRelease: func() string { return "6.12.0" },
		ReadFile:      func(string) ([]byte, error) { return nil, os.ErrNotExist },
		FindRunsc: func(string) (string, error) {
			return "", fmt.Errorf("corrupt binary: %w", ErrDigestMismatch)
		},
	})
	if p.OK || !strings.Contains(p.Reason, "failed SHA-256 verification") {
		t.Fatalf("ProbeWith wrapped ErrDigestMismatch = %+v, want SHA-256 verification reason", p)
	}
}

func TestInstallFromTarballAtomicLockRetainAndCancel(t *testing.T) {
	tarPath, pin := makeTestPinAndTarball(t)
	parent := t.TempDir()
	dest := filepath.Join(parent, RuntimeArtifactName)

	// Cancelled context fails before touching dest.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := installFromTarballWithPin(cctx, tarPath, dest, pin, true); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled install err = %v, want context.Canceled", err)
	}
	if _, err := os.Stat(dest); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cancelled install created dest: %v", err)
	}

	// First install populates dest and writes atomic receipt.
	if err := installFromTarballWithPin(context.Background(), tarPath, dest, pin, true); err != nil {
		t.Fatalf("first install: %v", err)
	}
	if _, err := verifyRuntimeDirWithPin(dest, pin); err != nil {
		t.Fatalf("verify after first install: %v", err)
	}
	if _, err := os.Stat(filepath.Join(parent, RuntimeArtifactName+".json")); err != nil {
		t.Fatalf("receipt missing after install: %v", err)
	}

	// Leave a sentinel file inside dest to confirm a second install under the
	// lock retains the already-verified installation instead of removing it.
	marker := filepath.Join(dest, ".retained-marker")
	if err := os.WriteFile(marker, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := installFromTarballWithPin(context.Background(), tarPath, dest, pin, false); err != nil {
		t.Fatalf("second install: %v", err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("second install unnecessarily replaced already-verified dest (marker err=%v)", err)
	}

	// While the install lock is held by another process/caller, a concurrent
	// install respects its context deadline instead of racing dest.
	if runtime.GOOS != "windows" {
		unlock, err := wall.LockFile(context.Background(), filepath.Join(parent, ".gvisor-install.lock"), true)
		if err != nil {
			t.Fatalf("LockFile: %v", err)
		}
		defer unlock()
		tctx, tcancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer tcancel()
		err = installFromTarballWithPin(tctx, tarPath, dest, pin, false)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("locked install err = %v, want context.DeadlineExceeded", err)
		}
	}
}

func TestExtractAllowlistedTarBZ2EnforcesAggregateEntryLimit(t *testing.T) {
	bzip2Bin, err := exec.LookPath("bzip2")
	if err != nil {
		t.Skip("bzip2 binary not available")
	}
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	for i := range 10005 {
		hdr := &tar.Header{
			Name:     fmt.Sprintf("ignored/%05d.txt", i),
			Mode:     0o644,
			Size:     0,
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
	}
	digests := make(map[string]string)
	for _, rel := range wallpins.GVisorRequiredBinaries() {
		body := []byte("bin:" + rel)
		h := sha256.Sum256(body)
		digests[rel] = hex.EncodeToString(h[:])
		if err := tw.WriteHeader(&tar.Header{
			Name:     rel,
			Mode:     0o755,
			Size:     int64(len(body)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bzip2Bin, "-c")
	cmd.Stdin = &tarBuf
	compressed, err := cmd.Output()
	if err != nil {
		t.Fatalf("bzip2 compress: %v", err)
	}
	tarPath := filepath.Join(t.TempDir(), "many-entries.tar.bz2")
	if err := os.WriteFile(tarPath, compressed, 0o600); err != nil {
		t.Fatal(err)
	}

	err = extractAllowlistedTarBZ2(context.Background(), tarPath, t.TempDir(), digests)
	if err == nil || !strings.Contains(err.Error(), "entries") {
		t.Fatalf("extractAllowlistedTarBZ2 with 10005 skipped entries = %v, want entry-limit error", err)
	}
}

func TestPinVerificationAndTamperRefusal(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		pin, err := PinForArch(arch)
		if err != nil {
			t.Fatalf("PinForArch(%s): %v", arch, err)
		}
		if len(pin.TarballSHA256) != 64 || !strings.HasPrefix(pin.TarballURL, "https://storage.googleapis.com/gvisor/releases/release/") {
			t.Errorf("bad pin for %s: %+v", arch, pin)
		}
		for _, bin := range wallpins.GVisorRequiredBinaries() {
			if len(pin.Binaries[bin]) != 64 {
				t.Errorf("pin %s missing SHA-256 for %s", arch, bin)
			}
		}
	}
	if _, err := PinForArch("mips64"); err == nil {
		t.Error("expected error for unsupported arch")
	}

	dir := t.TempDir()
	if _, err := VerifyRuntimeDir(dir, "amd64"); err == nil {
		t.Error("VerifyRuntimeDir accepted empty directory")
	}
	// Write wrong bytes for runsc and verify SHA-256 mismatch is caught.
	if err := os.WriteFile(filepath.Join(dir, "runsc"), []byte("tampered"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRuntimeDir(dir, "amd64"); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Errorf("VerifyRuntimeDir tamper err = %v, want SHA-256 mismatch", err)
	}

	badTar := filepath.Join(dir, "bad.tar.bz2")
	if err := os.WriteFile(badTar, []byte("not a valid archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := InstallFromTarball(badTar, filepath.Join(dir, "out"), "amd64"); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Errorf("InstallFromTarball bad digest err = %v, want SHA-256 mismatch", err)
	}
}
