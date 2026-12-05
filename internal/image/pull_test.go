package image

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

func testSHA256(b []byte) string {
	h := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(h[:])
}

func TestFetchRejectsOversizedConfigBlob(t *testing.T) {
	t.Run("descriptor over limit rejected before blob fetch", func(t *testing.T) {
		pad := strings.Repeat("a", 64*1024)
		cfgBytes := []byte(fmt.Sprintf(`{"architecture":"amd64","os":"linux","config":{"Env":["PAD=%s"]},"rootfs":{"type":"layers","diff_ids":[]}}`, pad))
		cfgDigest := testSHA256(cfgBytes)
		manifestBytes := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":%d},"layers":[]}`, cfgDigest, len(cfgBytes)))
		manifestDigest := testSHA256(manifestBytes)

		var blobFetches atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v2/":
				w.WriteHeader(http.StatusOK)
			case "/v2/test/app/manifests/" + manifestDigest:
				w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
				w.Header().Set("Docker-Content-Digest", manifestDigest)
				_, _ = w.Write(manifestBytes)
			case "/v2/test/app/blobs/" + cfgDigest:
				blobFetches.Add(1)
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write(cfgBytes)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		host := strings.TrimPrefix(srv.URL, "http://")
		_, _, err := Fetch(context.Background(), host+"/test/app:latest", manifestDigest, "amd64", PullOptions{
			Insecure:         true,
			MaxManifestBytes: 4096,
		})
		if err == nil {
			t.Fatal("Fetch accepted config descriptor larger than MaxManifestBytes")
		}
		if ie, ok := AsError(err); !ok || ie.Code != CodeBadLayer {
			t.Fatalf("Fetch err = %v, want %s", err, CodeBadLayer)
		}
		if got := blobFetches.Load(); got != 0 {
			t.Fatalf("config blob fetched %d times, want 0", got)
		}
	})

	t.Run("lying config body capped while streaming", func(t *testing.T) {
		pad := strings.Repeat("b", 64*1024)
		cfgBytes := []byte(fmt.Sprintf(`{"architecture":"amd64","os":"linux","config":{"Env":["PAD=%s"]},"rootfs":{"type":"layers","diff_ids":[]}}`, pad))
		cfgDigest := testSHA256(cfgBytes)
		// Manifest falsely claims config size is 128 bytes, below MaxManifestBytes=4096.
		manifestBytes := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":128},"layers":[]}`, cfgDigest))
		manifestDigest := testSHA256(manifestBytes)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v2/":
				w.WriteHeader(http.StatusOK)
			case "/v2/test/lie/manifests/" + manifestDigest:
				w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
				w.Header().Set("Docker-Content-Digest", manifestDigest)
				_, _ = w.Write(manifestBytes)
			case "/v2/test/lie/blobs/" + cfgDigest:
				// Stream with generic Content-Type and chunked transfer (no Content-Length).
				w.Header().Set("Content-Type", "application/octet-stream")
				fl, _ := w.(http.Flusher)
				for off := 0; off < len(cfgBytes); off += 2048 {
					end := min(off+2048, len(cfgBytes))
					if _, err := w.Write(cfgBytes[off:end]); err != nil {
						return
					}
					if fl != nil {
						fl.Flush()
					}
				}
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		host := strings.TrimPrefix(srv.URL, "http://")
		_, _, err := Fetch(context.Background(), host+"/test/lie:latest", manifestDigest, "amd64", PullOptions{
			Insecure:         true,
			MaxManifestBytes: 4096,
		})
		if err == nil {
			t.Fatal("Fetch accepted streamed oversized config blob")
		}
		if ie, ok := AsError(err); !ok || ie.Code != CodeBadLayer {
			t.Fatalf("Fetch err = %v, want %s", err, CodeBadLayer)
		}
	})
}

func TestFetchRejectsIndexMismatchedConfigPlatform(t *testing.T) {
	t.Run("registry index", func(t *testing.T) {
		armCfg := []byte(`{"architecture":"arm64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`)
		armCfgDigest := testSHA256(armCfg)
		armManifest := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":%d},"layers":[]}`, armCfgDigest, len(armCfg)))
		armManifestDigest := testSHA256(armManifest)
		idxBytes := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":%q,"size":%d,"platform":{"os":"linux","architecture":"amd64"}}]}`, armManifestDigest, len(armManifest)))
		idxDigest := testSHA256(idxBytes)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v2/":
				w.WriteHeader(http.StatusOK)
			case "/v2/test/spoof/manifests/" + idxDigest:
				w.Header().Set("Content-Type", "application/vnd.oci.image.index.v1+json")
				w.Header().Set("Docker-Content-Digest", idxDigest)
				_, _ = w.Write(idxBytes)
			case "/v2/test/spoof/manifests/" + armManifestDigest:
				w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
				w.Header().Set("Docker-Content-Digest", armManifestDigest)
				_, _ = w.Write(armManifest)
			case "/v2/test/spoof/blobs/" + armCfgDigest:
				w.Header().Set("Content-Type", "application/vnd.oci.image.config.v1+json")
				_, _ = w.Write(armCfg)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		host := strings.TrimPrefix(srv.URL, "http://")
		_, _, err := Fetch(context.Background(), host+"/test/spoof:latest", idxDigest, "amd64", PullOptions{Insecure: true})
		if err == nil {
			t.Fatal("Fetch accepted index whose child image config declared arm64 for amd64")
		}
		if ie, ok := AsError(err); !ok || ie.Code != CodeNotFound {
			t.Fatalf("Fetch err = %v, want %s", err, CodeNotFound)
		}
	})

	t.Run("layout index", func(t *testing.T) {
		layoutDir := t.TempDir()
		armImg, err := mutate.ConfigFile(empty.Image, &v1.ConfigFile{OS: "linux", Architecture: "arm64"})
		if err != nil {
			t.Fatal(err)
		}
		armImg = mutate.MediaType(armImg, types.OCIManifestSchema1)
		spoofIdx := mutate.AppendManifests(mutate.IndexMediaType(empty.Index, types.OCIImageIndex), mutate.IndexAddendum{
			Add: armImg,
			Descriptor: v1.Descriptor{
				MediaType: types.OCIManifestSchema1,
				Platform:  &v1.Platform{OS: "linux", Architecture: "amd64"},
			},
		})
		lp, err := layout.Write(layoutDir, spoofIdx)
		if err != nil {
			t.Fatal(err)
		}
		rootIdx, err := lp.ImageIndex()
		if err != nil {
			t.Fatal(err)
		}
		rootDig, err := rootIdx.Digest()
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = FetchFromLayout(layoutDir, rootDig.String(), "amd64")
		if err == nil {
			t.Fatal("FetchFromLayout accepted index whose child image config declared arm64 for amd64")
		}
		if ie, ok := AsError(err); !ok || ie.Code != CodeNotFound {
			t.Fatalf("FetchFromLayout err = %v, want %s", err, CodeNotFound)
		}
	})
}

func TestDefaultPlatformsReturnsClone(t *testing.T) {
	got := DefaultPlatforms()
	if len(got) < 2 {
		t.Fatalf("DefaultPlatforms() = %+v, want amd64 and arm64", got)
	}
	delete(got, "amd64")
	if _, err := DefaultForArch("amd64"); err != nil {
		t.Fatalf("mutating DefaultPlatforms() map corrupted DefaultForArch: %v", err)
	}
}
