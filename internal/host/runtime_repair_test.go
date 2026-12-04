package host

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
)

func buildTestTarZst(t *testing.T, member string, body []byte) []byte {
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

func buildTestTarGz(t *testing.T, member string, body []byte) []byte {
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

func TestRuntimeStatusVerifiedAndMemberArchiveRepair(t *testing.T) {
	useTempHostDirs(t)

	kern := bytes.Repeat([]byte("K"), 4096)
	vmm := bytes.Repeat([]byte("F"), 2048)
	kernArc := buildTestTarZst(t, "./opt/kata/vmlinux", kern)
	vmmArc := buildTestTarGz(t, "release/firecracker", vmm)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kern.tar.zst":
			_, _ = w.Write(kernArc)
		case "/vmm.tgz":
			_, _ = w.Write(vmmArc)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	allowTestRuntimeHTTP(t, srv)

	kHex := sha256HexBytes(kern)
	vHex := sha256HexBytes(vmm)
	items := []api.RuntimeAsset{
		{
			Kind:          "kernel",
			Name:          "guest",
			Arch:          "amd64",
			SHA256:        kHex,
			Size:          int64(len(kern)),
			URL:           srv.URL + "/kern.tar.zst",
			ArchiveFormat: "tar.zst",
			ArchiveMember: "./opt/kata/vmlinux",
			ArchiveSHA256: sha256HexBytes(kernArc),
			ArchiveSize:   int64(len(kernArc)),
		},
		{
			Kind:          "vmm",
			Name:          "firecracker",
			Arch:          "amd64",
			SHA256:        vHex,
			Size:          int64(len(vmm)),
			URL:           srv.URL + "/vmm.tgz",
			ArchiveFormat: "tar.gz",
			ArchiveMember: "release/firecracker",
			ArchiveSHA256: sha256HexBytes(vmmArc),
			ArchiveSize:   int64(len(vmmArc)),
		},
	}

	if _, err := FetchRuntime(context.Background(), api.RuntimeFetchArgs{
		Release: "0.9.0",
		Runtime: "test-label",
		Items:   items,
	}); err != nil {
		t.Fatalf("FetchRuntime archives: %v", err)
	}

	// Flip 1 byte in-place on kernel (exact same size!).
	kPath := paths.ArtefactFile(kHex)
	flipped := append([]byte(nil), kern...)
	flipped[0] ^= 0x01
	if err := os.Chmod(kPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kPath, flipped, 0o444); err != nil {
		t.Fatal(err)
	}

	unverified, err := RuntimeStatusReport()
	if err != nil || unverified.Files[kHex] != int64(len(kern)) {
		t.Fatalf("unverified RuntimeStatusReport = (%+v, %v)", unverified.Files, err)
	}
	verified, err := RuntimeStatusReportWith(true, []string{kHex, vHex})
	if err != nil {
		t.Fatalf("verified RuntimeStatusReportWith: %v", err)
	}
	if _, ok := verified.Files[kHex]; ok {
		t.Fatalf("verified status failed to omit in-place corrupted kernel: %+v", verified.Files)
	}
	if verified.Files[vHex] != int64(len(vmm)) {
		t.Fatalf("verified status omitted valid vmm: %+v", verified.Files)
	}

	// FetchRuntime repairs the corrupted kernel cleanly.
	res, err := FetchRuntime(context.Background(), api.RuntimeFetchArgs{
		Release:    "0.9.0",
		Runtime:    "test-label",
		Items:      []api.RuntimeAsset{items[0]},
		LabelItems: items,
	})
	if err != nil {
		t.Fatalf("FetchRuntime repair: %v", err)
	}
	if len(res.Installed) != 1 || res.Installed[0].AlreadyPresent {
		t.Fatalf("repair result = %+v, want fresh install", res.Installed)
	}
	if got, err := os.ReadFile(kPath); err != nil || !bytes.Equal(got, kern) {
		t.Fatalf("repaired kernel mismatch: len=%d err=%v", len(got), err)
	}
	after, err := RuntimeStatusReportWith(true, []string{kHex, vHex})
	if err != nil || after.Files[kHex] != int64(len(kern)) || after.Files[vHex] != int64(len(vmm)) {
		t.Fatalf("verified status after repair = (%+v, %v)", after.Files, err)
	}
}
