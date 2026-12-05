package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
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
