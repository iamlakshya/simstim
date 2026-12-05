//go:build !windows

// These tests run the real host side over a local /bin/sh transport, which runs
// on Linux and macOS only.

package client

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
)

func makeTestTarZst(t *testing.T, member string, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	if err := tw.WriteHeader(&tar.Header{Name: member, Mode: 0o644, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func makeTestTarGz(t *testing.T, member string, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	if err := tw.WriteHeader(&tar.Header{Name: member, Mode: 0o755, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestEnsureRuntimeMemberArchiveAndRepairModes(t *testing.T) {
	conn, tr := dialLocalBridge(t)

	kernelBytes := bytes.Repeat([]byte("K"), 8192)
	fcBytes := bytes.Repeat([]byte("F"), 4096)
	kernArchive := makeTestTarZst(t, "./opt/kata/share/kata-containers/vmlinux-test", kernelBytes)
	fcArchive := makeTestTarGz(t, "release/firecracker-test", fcBytes)

	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/kata.tar.zst":
			_, _ = w.Write(kernArchive)
		case "/fc.tgz":
			_, _ = w.Write(fcArchive)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	restoreHost := host.SetRuntimeHTTPForTest(srv.Client(), false)
	defer restoreHost()

	manifest := api.RuntimeManifest{
		Release: "0.9.0",
		Runtime: "test-rt-1",
		Items: []api.RuntimeAsset{
			{
				Kind:          "kernel",
				Name:          "guest",
				Arch:          "amd64",
				SHA256:        runtimeTestSHA(kernelBytes),
				Size:          int64(len(kernelBytes)),
				URL:           srv.URL + "/kata.tar.zst",
				ArchiveFormat: "tar.zst",
				ArchiveMember: "./opt/kata/share/kata-containers/vmlinux-test",
				ArchiveSHA256: runtimeTestSHA(kernArchive),
				ArchiveSize:   int64(len(kernArchive)),
			},
			{
				Kind:          "vmm",
				Name:          "firecracker",
				Arch:          "amd64",
				SHA256:        runtimeTestSHA(fcBytes),
				Size:          int64(len(fcBytes)),
				URL:           srv.URL + "/fc.tgz",
				ArchiveFormat: "tar.gz",
				ArchiveMember: "release/firecracker-test",
				ArchiveSHA256: runtimeTestSHA(fcArchive),
				ArchiveSize:   int64(len(fcArchive)),
			},
		},
	}

	// 1. Host mode downloads archives, verifies archive + extracted digests, and stores raw files.
	res, err := EnsureRuntime(context.Background(), conn, EnsureRuntimeOptions{
		Mode:     api.ImagesFetchHost,
		Manifest: manifest,
		Arch:     "amd64",
	})
	if err != nil {
		t.Fatalf("EnsureRuntime host mode: %v", err)
	}
	if len(res.Installed) != 2 {
		t.Fatalf("installed = %d, want 2", len(res.Installed))
	}
	kPath := paths.ArtefactFile(runtimeTestSHA(kernelBytes))
	fPath := paths.ArtefactFile(runtimeTestSHA(fcBytes))
	if got, err := os.ReadFile(kPath); err != nil || !bytes.Equal(got, kernelBytes) {
		t.Fatalf("stored kernel mismatch: len=%d err=%v", len(got), err)
	}
	if fi, err := os.Stat(kPath); err != nil || fi.Mode().Perm() != 0o444 {
		t.Fatalf("stored kernel mode = %v, err=%v", fi, err)
	}
	if got, err := os.ReadFile(fPath); err != nil || !bytes.Equal(got, fcBytes) {
		t.Fatalf("stored firecracker mismatch: len=%d err=%v", len(got), err)
	}
	if fi, err := os.Stat(fPath); err != nil || fi.Mode().Perm() != 0o555 {
		t.Fatalf("stored firecracker mode = %v, err=%v", fi, err)
	}

	// 2. Append 1 byte to kernel -> EnsureRuntime detects and repairs it.
	if err := os.Chmod(kPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kPath, append(append([]byte(nil), kernelBytes...), 'X'), 0o444); err != nil {
		t.Fatal(err)
	}
	resRepair1, err := EnsureRuntime(context.Background(), conn, EnsureRuntimeOptions{
		Mode:     api.ImagesFetchHost,
		Manifest: manifest,
		Arch:     "amd64",
	})
	if err != nil {
		t.Fatalf("repair appended kernel: %v", err)
	}
	if len(resRepair1.Installed) != 1 || resRepair1.AlreadyPresent != 1 {
		t.Fatalf("repair appended res = %+v, want 1 installed, 1 already present", resRepair1)
	}
	if got, err := os.ReadFile(kPath); err != nil || !bytes.Equal(got, kernelBytes) {
		t.Fatalf("repaired kernel bytes mismatch: len=%d err=%v", len(got), err)
	}

	// 3. Flip 1 byte in-place (exact same size!) -> EnsureRuntime still detects via SHA-256 and repairs it in laptop mode.
	flipped := append([]byte(nil), fcBytes...)
	flipped[0] ^= 0xff
	if err := os.Chmod(fPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fPath, flipped, 0o555); err != nil {
		t.Fatal(err)
	}
	hitsBefore := hits.Load()
	resRepair2, err := EnsureRuntime(context.Background(), conn, EnsureRuntimeOptions{
		Mode:       api.ImagesFetchLaptop,
		Manifest:   manifest,
		Arch:       "amd64",
		Transport:  tr,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("repair in-place flipped firecracker via laptop mode: %v", err)
	}
	if len(resRepair2.Installed) != 1 || resRepair2.AlreadyPresent != 1 {
		t.Fatalf("repair flipped res = %+v, want 1 installed, 1 already present", resRepair2)
	}
	if got := hits.Load(); got != hitsBefore+1 {
		t.Fatalf("laptop download hits = %d, want %d", got, hitsBefore+1)
	}
	if got, err := os.ReadFile(fPath); err != nil || !bytes.Equal(got, fcBytes) {
		t.Fatalf("repaired firecracker bytes mismatch: len=%d err=%v", len(got), err)
	}
	// Verify extracted firecracker binary was cached on the laptop.
	if cached, err := os.ReadFile(filepath.Join(RuntimeCacheDir(), runtimeTestSHA(fcBytes))); err != nil || !bytes.Equal(cached, fcBytes) {
		t.Fatalf("laptop cached extracted firecracker mismatch: len=%d err=%v", len(cached), err)
	}
}
