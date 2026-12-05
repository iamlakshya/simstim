package client

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wallpins"
)

func TestDefaultRuntimeManifestDerivedFromPins(t *testing.T) {
	m := DefaultRuntimeManifest()
	if !api.ValidRuntimeLabel(m.Runtime) {
		t.Fatalf("DefaultRuntimeManifest().Runtime = %q, invalid label", m.Runtime)
	}
	if len(m.Items) == 0 {
		t.Fatal("DefaultRuntimeManifest() returned empty items")
	}

	for _, arch := range []string{"amd64", "arm64"} {
		items := m.ItemsForArch(arch)
		if len(items) != 5 {
			t.Fatalf("ItemsForArch(%s) = %d items, want 5: %+v", arch, len(items), items)
		}
		byName := make(map[string]api.RuntimeAsset, len(items))
		for _, it := range items {
			byName[it.Name] = it
		}

		cp, err := wallpins.CHVForArch(arch)
		if err != nil {
			t.Fatal(err)
		}
		fp, err := wallpins.FirecrackerForArch(arch)
		if err != nil {
			t.Fatal(err)
		}
		gp, err := wallpins.GVisorForArch(arch)
		if err != nil {
			t.Fatal(err)
		}

		vmm := byName["cloud-hypervisor"]
		if vmm.Kind != "vmm" || vmm.SHA256 != cp.VMM.SHA256 || vmm.Size != cp.VMM.Size || vmm.FSVerity != cp.VMM.FSVerity || vmm.URL != cp.VMM.URL {
			t.Errorf("%s cloud-hypervisor mismatch: %+v vs %+v", arch, vmm, cp.VMM)
		}
		rem := byName["ch-remote"]
		if rem.Kind != "vmm" || rem.SHA256 != cp.CHRemote.SHA256 || rem.Size != cp.CHRemote.Size || rem.FSVerity != cp.CHRemote.FSVerity || rem.URL != cp.CHRemote.URL {
			t.Errorf("%s ch-remote mismatch: %+v vs %+v", arch, rem, cp.CHRemote)
		}
		kern := byName["guest"]
		if kern.Kind != "kernel" || kern.SHA256 != cp.Kernel.KernelSHA256 || kern.Size != cp.Kernel.KernelSize ||
			kern.FSVerity != cp.Kernel.KernelFSVerity || kern.URL != cp.Kernel.Archive.URL ||
			kern.ArchiveFormat != "tar.zst" || kern.ArchiveMember != cp.Kernel.ArchiveMember ||
			kern.ArchiveSHA256 != cp.Kernel.Archive.SHA256 || kern.ArchiveSize != cp.Kernel.Archive.Size || !kern.IsMemberArchive() {
			t.Errorf("%s kernel mismatch: %+v vs %+v", arch, kern, cp.Kernel)
		}
		fc := byName["firecracker"]
		if fc.Kind != "vmm" || fc.SHA256 != fp.VMM.SHA256 || fc.Size != fp.VMM.Size || fc.URL != fp.VMM.URL ||
			fc.ArchiveFormat != "tar.gz" || fc.ArchiveMember != fp.VMM.ArchiveMember ||
			fc.ArchiveSHA256 != fp.VMM.ArchiveSHA256 || fc.ArchiveSize != fp.VMM.ArchiveSize || !fc.IsMemberArchive() {
			t.Errorf("%s firecracker mismatch: %+v vs %+v", arch, fc, fp.VMM)
		}
		gv := byName["runsc"]
		if gv.Kind != "gvisor" || gv.SHA256 != gp.TarballSHA256 || gv.Size != gp.TarballSize || gv.URL != gp.TarballURL ||
			gv.ArchiveFormat != "tar.bz2" || !gv.IsBundleArchive() {
			t.Errorf("%s gvisor mismatch: %+v vs %+v", arch, gv, gp)
		}
	}
}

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
	if runtime.GOOS == "windows" {
		t.Skip("shell transport test requires POSIX /bin/sh")
	}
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

func TestDefaultRuntimeManifestUpstreamSizes(t *testing.T) {
	mode := os.Getenv("VERIFY_UPSTREAM_PINS")
	if mode == "" {
		t.Skip("set VERIFY_UPSTREAM_PINS=1 (HEAD) or VERIFY_UPSTREAM_PINS=full (GET + SHA-256) to verify live upstream runtime assets")
	}
	hc := &http.Client{Timeout: 3 * time.Minute}
	m := DefaultRuntimeManifest()
	for _, arch := range []string{"amd64", "arm64"} {
		for _, it := range m.ItemsForArch(arch) {
			wantSize := it.Size
			wantSHA := it.SHA256
			if it.IsMemberArchive() {
				wantSize = it.ArchiveSize
				wantSHA = it.ArchiveSHA256
			}
			method := http.MethodHead
			if mode == "full" {
				method = http.MethodGet
			}
			req, err := http.NewRequestWithContext(context.Background(), method, it.URL, nil)
			if err != nil {
				t.Fatalf("%s/%s request: %v", arch, it.Name, err)
			}
			resp, err := hc.Do(req)
			if err != nil {
				t.Fatalf("%s/%s %s %s: %v", arch, it.Name, method, it.URL, err)
			}
			if resp.StatusCode != http.StatusOK {
				_ = resp.Body.Close()
				t.Fatalf("%s/%s %s %s: HTTP %d", arch, it.Name, method, it.URL, resp.StatusCode)
			}
			if resp.ContentLength != wantSize {
				_ = resp.Body.Close()
				t.Errorf("%s/%s Content-Length = %d, manifest has %d (%s)", arch, it.Name, resp.ContentLength, wantSize, it.URL)
				continue
			}
			if mode == "full" {
				h := sha256.New()
				n, err := io.Copy(h, resp.Body)
				_ = resp.Body.Close()
				if err != nil {
					t.Fatalf("%s/%s read body: %v", arch, it.Name, err)
				}
				if n != wantSize {
					t.Errorf("%s/%s downloaded %d bytes, manifest has %d", arch, it.Name, n, wantSize)
				}
				if gotSHA := hex.EncodeToString(h.Sum(nil)); gotSHA != wantSHA {
					t.Errorf("%s/%s SHA-256 = %s, manifest has %s", arch, it.Name, gotSHA, wantSHA)
				}
			} else {
				_ = resp.Body.Close()
			}
		}
	}
}
