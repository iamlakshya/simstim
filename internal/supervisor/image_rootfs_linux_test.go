//go:build linux

package supervisor_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/image/imagetest"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/supervisor"
	"github.com/iamlakshya/simstim/internal/wall/process"
)

func pushRunnableOCIImage(t *testing.T, srvURL, repoTag string, extraFiles map[string]string) (refStr, digest string) {
	t.Helper()
	baseRoot := imagetest.BuildRootfs(t, []string{"sh", "cat", "sleep", "touch"})

	var tbuf bytes.Buffer
	tw := tar.NewWriter(&tbuf)
	written := map[string]bool{}
	var writeDir func(name string)
	writeDir = func(name string) {
		name = strings.Trim(name, "/")
		if name == "" || written["d:"+name] {
			return
		}
		if idx := strings.LastIndex(name, "/"); idx > 0 {
			writeDir(name[:idx])
		}
		written["d:"+name] = true
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Typeflag: tar.TypeDir,
			Mode:     0o755,
		}); err != nil {
			t.Fatalf("tar dir %s: %v", name, err)
		}
	}

	err := filepath.WalkDir(baseRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(baseRoot, p)
		if err != nil || rel == "." {
			return err
		}
		slash := filepath.ToSlash(rel)
		if d.IsDir() {
			writeDir(slash)
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			if idx := strings.LastIndex(slash, "/"); idx > 0 {
				writeDir(slash[:idx])
			}
			return tw.WriteHeader(&tar.Header{
				Name:     slash,
				Typeflag: tar.TypeSymlink,
				Linkname: link,
				Mode:     0o777,
			})
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if idx := strings.LastIndex(slash, "/"); idx > 0 {
			writeDir(slash[:idx])
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		mode := int64(0o644)
		if info.Mode()&0o111 != 0 {
			mode = 0o755
		}
		if err := tw.WriteHeader(&tar.Header{
			Name:     slash,
			Typeflag: tar.TypeReg,
			Mode:     mode,
			Size:     int64(len(data)),
		}); err != nil {
			return err
		}
		_, err = tw.Write(data)
		return err
	})
	if err != nil {
		t.Fatalf("walk base rootfs: %v", err)
	}
	for path, body := range extraFiles {
		clean := strings.TrimPrefix(path, "/")
		if idx := strings.LastIndex(clean, "/"); idx > 0 {
			writeDir(clean[:idx])
		}
		if err := tw.WriteHeader(&tar.Header{
			Name:     clean,
			Typeflag: tar.TypeReg,
			Mode:     0o644,
			Size:     int64(len(body)),
		}); err != nil {
			t.Fatalf("tar extra %s: %v", clean, err)
		}
		if _, err := io.WriteString(tw, body); err != nil {
			t.Fatalf("tar write %s: %v", clean, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}

	tarBytes := tbuf.Bytes()
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		var gz bytes.Buffer
		zw := gzip.NewWriter(&gz)
		if _, err := zw.Write(tarBytes); err != nil {
			return nil, err
		}
		if err := zw.Close(); err != nil {
			return nil, err
		}
		return io.NopCloser(bytes.NewReader(gz.Bytes())), nil
	}, tarball.WithMediaType(types.OCILayer), tarball.WithCompressedCaching)
	if err != nil {
		t.Fatalf("layer: %v", err)
	}
	img, err := mutate.AppendLayers(empty.Image, layer)
	if err != nil {
		t.Fatalf("append layers: %v", err)
	}
	cfg, err := img.ConfigFile()
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	cfg = cfg.DeepCopy()
	cfg.OS = "linux"
	cfg.Architecture = runtime.GOARCH
	img, err = mutate.ConfigFile(img, cfg)
	if err != nil {
		t.Fatalf("set config: %v", err)
	}
	refStr = strings.TrimPrefix(srvURL, "http://") + "/" + repoTag
	ref, err := name.ParseReference(refStr, name.Insecure)
	if err != nil {
		t.Fatalf("parse ref: %v", err)
	}
	if err := remote.Write(ref, img); err != nil {
		t.Fatalf("push image: %v", err)
	}
	d, err := img.Digest()
	if err != nil {
		t.Fatalf("digest: %v", err)
	}
	return refStr, d.String()
}

// TestProcessWallRunsFromPulledOCIImageRootfs verifies decision 0061 end to end:
// pulling a pinned OCI image unpacks a sealed read-only rootfs in the host
// store, --wall process mounts that rootfs at / with zero host /usr or /etc
// mounts, records the digest in the session manifest, prevents image rm while
// referenced, and fails closed if the image root hash is tampered with.
func TestProcessWallRunsFromPulledOCIImageRootfs(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	probe := process.Driver{}.Probe(ctx)
	if !probe.OK {
		t.Skipf("process wall unavailable: %s (%s)", probe.Reason, probe.Fix)
	}

	th := hosttest.New(t)
	srv := httptest.NewServer(registry.New())
	defer srv.Close()

	refStr, platDigest := pushRunnableOCIImage(t, srv.URL, "acme/session-img:v1", map[string]string{
		"etc/image-origin":                 "from-pinned-oci-image-0061\n",
		"usr/local/share/image-marker.txt": "only-in-session-image\n",
	})

	store := host.ImageStore()
	rec, err := store.Pull(ctx, image.PullRequest{
		Ref:         refStr,
		Digest:      platDigest,
		Arch:        runtime.GOARCH,
		PullOptions: image.PullOptions{Insecure: true},
	})
	if err != nil {
		t.Fatalf("store.Pull: %v", err)
	}
	if _, ok := store.HasRootfs(rec.PlatformDigest); !ok {
		t.Fatalf("store.Pull did not unpack rootfs for %s", rec.PlatformDigest)
	}

	// Plant a host canary file under $HOME to prove host folders stay hidden.
	canaryPath := filepath.Join(th.Home, "host-secret-canary.txt")
	if err := os.WriteFile(canaryPath, []byte("HOST_SECRET_CANARY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wsHost := filepath.Join(th.Root, "proj")
	if err := os.MkdirAll(wsHost, 0o700); err != nil {
		t.Fatal(err)
	}

	script := strings.Join([]string{
		`cat /etc/image-origin`,
		`cat /usr/local/share/image-marker.txt`,
		`if touch /cannot-write 2>/dev/null; then echo ROOT_RW; else echo ROOT_RO; fi`,
		`if touch /usr/local/share/image-marker.txt 2>/dev/null; then echo USR_RW; else echo USR_RO; fi`,
		`echo WORK_OK > /work/proj/work.txt && cat /work/proj/work.txt`,
		`if [ -e '` + canaryPath + `' ]; then echo CANARY_LEAKED; else echo CANARY_HIDDEN; fi`,
		`echo IMAGE_E2E_DONE`,
		`exec sleep 60`,
	}, "; ")

	info, err := host.New(host.NewArgs{
		Agent: "shell",
		Argv:  []string{"/bin/sh", "-c", script},
		Cwd:   wsHost,
		Name:  "oci-rootfs-e2e",
		Wall:  "process",
		Image: refStr,
		Cols:  80,
		Rows:  24,
	})
	if err != nil {
		t.Fatalf("host.New(--wall process --image %s): %v", refStr, err)
	}
	t.Cleanup(func() { _, _ = host.Delete(info.ID) })

	if info.Wall == nil || info.Wall.Image != refStr || info.Wall.ImageDigest != rec.PlatformDigest {
		t.Fatalf("SessionInfo.Wall = %+v, want Image=%q ImageDigest=%q", info.Wall, refStr, rec.PlatformDigest)
	}
	m, err := host.LoadManifest(info.ID)
	if err != nil {
		t.Fatal(err)
	}
	if m.Image == nil || m.Image.PlatformDigest != rec.PlatformDigest || m.Image.RootHash != rec.RootHash {
		t.Fatalf("Manifest.Image = %+v, want digest=%q roothash=%q", m.Image, rec.PlatformDigest, rec.RootHash)
	}
	if len(m.Wall.ExtraRO) != 0 {
		t.Fatalf("Manifest.Wall.ExtraRO = %+v, want zero host mounts for in-image command", m.Wall.ExtraRO)
	}

	var output string
	hosttest.WaitFor(t, 15*time.Second, "oci image process wall markers", func() bool {
		raw, perr := host.HolderRequest(info.ID, "peek", map[string]int{"bytes": 65536}, 2*time.Second)
		if perr != nil {
			return false
		}
		var res struct {
			Data []byte `json:"data"`
		}
		if json.Unmarshal(raw, &res) != nil {
			return false
		}
		output = string(res.Data)
		return strings.Contains(output, "IMAGE_E2E_DONE")
	})

	for _, want := range []string{
		"from-pinned-oci-image-0061",
		"only-in-session-image",
		"ROOT_RO",
		"USR_RO",
		"WORK_OK",
		"CANARY_HIDDEN",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("guest output missing %q:\n%s", want, output)
		}
	}
	if strings.Contains(output, "HOST_SECRET_CANARY") || strings.Contains(output, "CANARY_LEAKED") {
		t.Fatalf("host canary leaked into OCI image process wall:\n%s", output)
	}

	// While the process-wall session references the image, host.RemoveImage must refuse with image_in_use.
	if _, err := host.RemoveImage(rec.PlatformDigest); err == nil {
		t.Fatal("RemoveImage succeeded while process-wall session references it")
	} else {
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != image.CodeInUse {
			t.Fatalf("RemoveImage err = %#v, want image_in_use", err)
		}
	}

	// Tampered manifest RootHash must fail closed when constructing the process sandbox.
	tampered := *m
	tamperedImg := *m.Image
	tamperedImg.RootHash = strings.Repeat("f", 64)
	tampered.Image = &tamperedImg
	badSB := supervisor.NewProcessSandbox(info.ID, "/bin/true", &tampered)
	if _, err := badSB.Start(ctx); err == nil {
		t.Fatal("NewProcessSandbox with tampered RootHash started, want fail-closed error")
	}

	// Deleting the session releases the image so RemoveImage succeeds cleanly.
	if _, err := host.Delete(info.ID); err != nil {
		t.Fatalf("host.Delete: %v", err)
	}
	if _, err := host.RemoveImage(rec.PlatformDigest); err != nil {
		t.Fatalf("RemoveImage after session delete: %v", err)
	}
}
