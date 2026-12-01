package image

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestLoadLockRejectsOversizedFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "images.lock")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxLockFileBytes + 16); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadLock(p); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("LoadLock(oversized) err = %v, want size limit error", err)
	}
}

func TestEnsureRootfsHonoursExplicitDigestPin(t *testing.T) {
	storeDir := filepath.Join(t.TempDir(), "images")
	s := NewStore(storeDir)
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	seedRootfs := func(ref, hexDig string, convertedAt time.Time) {
		rfDir := s.RootfsPath(hexDig)
		if err := os.MkdirAll(rfDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(s.ImagePath(hexDig), []byte("img"), 0o600); err != nil {
			t.Fatal(err)
		}
		rec := api.ImageRecord{
			Ref:            ref,
			Digest:         "sha256:" + hexDig,
			PlatformDigest: "sha256:" + hexDig,
			Arch:           runtime.GOARCH,
			RootHash:       strings.Repeat("1", 64),
			ConvertedAt:    convertedAt,
			UsedAt:         now,
		}
		if err := s.writeRecord(hexDig, rec); err != nil {
			t.Fatal(err)
		}
		rfRec := RootfsRecord{
			PlatformDigest: rec.PlatformDigest,
			RootHash:       rec.RootHash,
			TarSHA256:      strings.Repeat("2", 64),
			ExtractedAt:    now,
		}
		if err := s.writeRootfsRecord(hexDig, rfRec); err != nil {
			t.Fatal(err)
		}
	}

	oldHex := strings.Repeat("a", 64)
	newHex := strings.Repeat("b", 64)
	missingHex := strings.Repeat("c", 64)
	seedRootfs("example.com/dev:latest", oldHex, now.Add(-2*time.Hour))
	seedRootfs("example.com/dev:latest", newHex, now.Add(-1*time.Hour))

	// Explicit older Digest must resolve to oldHex, not the newer same-ref image.
	gotRec, gotDir, err := s.EnsureRootfs(context.Background(), PullRequest{
		Ref:    "example.com/dev:latest",
		Digest: "sha256:" + oldHex,
		Arch:   runtime.GOARCH,
	})
	if err != nil {
		t.Fatalf("EnsureRootfs(explicit old digest): %v", err)
	}
	if gotRec.PlatformDigest != "sha256:"+oldHex || gotDir != s.RootfsPath(oldHex) {
		t.Fatalf("EnsureRootfs = (%s, %s), want sha256:%s", gotRec.PlatformDigest, gotDir, oldHex)
	}

	// Missing explicit Digest must NOT fall back to newHex by ref.
	_, _, err = s.EnsureRootfs(context.Background(), PullRequest{
		Ref:    "example.com/dev:latest",
		Digest: "sha256:" + missingHex,
		Arch:   runtime.GOARCH,
	})
	if ie, ok := AsError(err); !ok || ie.Code != CodeNotFound {
		t.Fatalf("EnsureRootfs(missing explicit digest) err = %v, want %s", err, CodeNotFound)
	}
}

func TestEnsureRootfsHonoursCancelledContextWhenLocked(t *testing.T) {
	storeDir := filepath.Join(t.TempDir(), "images")
	s := NewStore(storeDir)
	hexDig := strings.Repeat("d", 64)
	imgDir := filepath.Join(storeDir, hexDig)
	if err := os.MkdirAll(imgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.ImagePath(hexDig), []byte("img"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := api.ImageRecord{
		Ref:            "example.com/locked:1",
		Digest:         "sha256:" + hexDig,
		PlatformDigest: "sha256:" + hexDig,
		Arch:           runtime.GOARCH,
		ConvertedAt:    time.Now().Add(-24 * time.Hour),
		UsedAt:         time.Now().Add(-24 * time.Hour),
	}
	if err := s.writeRecord(hexDig, rec); err != nil {
		t.Fatal(err)
	}

	// Hold the per-digest lock exclusively so any un-cancellable flock would hang.
	unlock, err := lockFile(s.lockPath(hexDig), true)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()

	// Legacy unpack path must abort immediately when ctx is already cancelled.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	_, _, err = s.EnsureRootfs(ctx, PullRequest{
		Ref:    "example.com/locked:1",
		Digest: "sha256:" + hexDig,
		Arch:   runtime.GOARCH,
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("locked EnsureRootfs(unpack, cancelled) err = %v, want context.Canceled", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("locked EnsureRootfs(unpack, cancelled) took %v", time.Since(start))
	}

	// Fast path with stale UsedAt: touchIfStale must honour deadline and return promptly.
	if err := os.MkdirAll(s.RootfsPath(hexDig), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.writeRootfsRecord(hexDig, RootfsRecord{
		PlatformDigest: rec.PlatformDigest,
		TarSHA256:      strings.Repeat("3", 64),
		ExtractedAt:    time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	tctx, tcancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer tcancel()
	start = time.Now()
	gotRec, gotDir, err := s.EnsureRootfs(tctx, PullRequest{
		Ref:    "example.com/locked:1",
		Digest: "sha256:" + hexDig,
		Arch:   runtime.GOARCH,
	})
	if err != nil || gotDir != s.RootfsPath(hexDig) || gotRec.PlatformDigest != rec.PlatformDigest {
		t.Fatalf("locked EnsureRootfs(fast path) = (%+v, %q, %v)", gotRec, gotDir, err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("locked EnsureRootfs(fast path) blocked for %v", time.Since(start))
	}
}

func TestFetchRedirectPreservesConfigAndManifestByteCaps(t *testing.T) {
	t.Run("307 redirected config blob enforces MaxManifestBytes", func(t *testing.T) {
		pad := strings.Repeat("z", 64*1024)
		cfgBytes := []byte(fmt.Sprintf(`{"architecture":"amd64","os":"linux","config":{"Env":["PAD=%s"]},"rootfs":{"type":"layers","diff_ids":[]}}`, pad))
		cfgDigest := testSHA256(cfgBytes)
		manifestBytes := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":128},"layers":[]}`, cfgDigest))
		manifestDigest := testSHA256(manifestBytes)

		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v2/":
				w.WriteHeader(http.StatusOK)
			case "/v2/test/redir/manifests/" + manifestDigest:
				w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
				w.Header().Set("Docker-Content-Digest", manifestDigest)
				_, _ = w.Write(manifestBytes)
			case "/v2/test/redir/blobs/" + cfgDigest:
				http.Redirect(w, r, srv.URL+"/cdn/opaque-blob-object", http.StatusTemporaryRedirect)
			case "/cdn/opaque-blob-object":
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
		_, _, err := Fetch(context.Background(), host+"/test/redir:latest", manifestDigest, "amd64", PullOptions{
			Insecure:         true,
			MaxManifestBytes: 4096,
		})
		if ie, ok := AsError(err); !ok || ie.Code != CodeBadLayer {
			t.Fatalf("redirected oversized config err = %v, want %s", err, CodeBadLayer)
		}
	})

	t.Run("307 redirected manifest enforces MaxManifestBytes", func(t *testing.T) {
		bigManifest := []byte(`{"schemaVersion":2,"pad":"` + strings.Repeat("m", 64*1024) + `"}`)
		manifestDigest := testSHA256(bigManifest)

		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v2/":
				w.WriteHeader(http.StatusOK)
			case "/v2/test/mredir/manifests/" + manifestDigest:
				http.Redirect(w, r, srv.URL+"/cdn/opaque-manifest-object", http.StatusTemporaryRedirect)
			case "/cdn/opaque-manifest-object":
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write(bigManifest)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		host := strings.TrimPrefix(srv.URL, "http://")
		_, _, err := Fetch(context.Background(), host+"/test/mredir:latest", manifestDigest, "amd64", PullOptions{
			Insecure:         true,
			MaxManifestBytes: 4096,
		})
		if ie, ok := AsError(err); !ok || ie.Code != CodeBadLayer {
			t.Fatalf("redirected oversized manifest err = %v, want %s", err, CodeBadLayer)
		}
	})

	t.Run("negative platform manifest size in index is rejected", func(t *testing.T) {
		childDigest := "sha256:" + strings.Repeat("e", 64)
		idxBytes := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":%q,"size":-1,"platform":{"os":"linux","architecture":"amd64"}}]}`, childDigest))
		idxDigest := testSHA256(idxBytes)

		var childFetches atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v2/":
				w.WriteHeader(http.StatusOK)
			case "/v2/test/neg/manifests/" + idxDigest:
				w.Header().Set("Content-Type", "application/vnd.oci.image.index.v1+json")
				w.Header().Set("Docker-Content-Digest", idxDigest)
				_, _ = w.Write(idxBytes)
			case "/v2/test/neg/manifests/" + childDigest:
				childFetches.Add(1)
				http.NotFound(w, r)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		host := strings.TrimPrefix(srv.URL, "http://")
		_, _, err := Fetch(context.Background(), host+"/test/neg:latest", idxDigest, "amd64", PullOptions{Insecure: true})
		if ie, ok := AsError(err); !ok || ie.Code != CodeBadLayer {
			t.Fatalf("negative match.Size err = %v, want %s", err, CodeBadLayer)
		}
		if got := childFetches.Load(); got != 0 {
			t.Fatalf("child manifest fetched %d times after negative size, want 0", got)
		}
	})

	t.Run("FetchFromLayout rejects oversized index.json and manifest blobs", func(t *testing.T) {
		// 1. Oversized index.json
		dir1 := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir1, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Create(filepath.Join(dir1, "index.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(MaxManifestBytes + 64); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		_ = f.Close()
		_, _, err = FetchFromLayout(dir1, "sha256:"+strings.Repeat("a", 64), "amd64")
		if ie, ok := AsError(err); !ok || ie.Code != CodeBadLayer {
			t.Fatalf("FetchFromLayout(oversized index.json) err = %v, want %s", err, CodeBadLayer)
		}

		// 2. Oversized manifest blob referenced from valid index.json
		dir2 := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir2, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		manHex := strings.Repeat("f", 64)
		blobDir := filepath.Join(dir2, "blobs", "sha256")
		if err := os.MkdirAll(blobDir, 0o700); err != nil {
			t.Fatal(err)
		}
		bf, err := os.Create(filepath.Join(blobDir, manHex))
		if err != nil {
			t.Fatal(err)
		}
		if err := bf.Truncate(MaxManifestBytes + 64); err != nil {
			_ = bf.Close()
			t.Fatal(err)
		}
		_ = bf.Close()
		idxJSON, err := json.Marshal(map[string]any{
			"schemaVersion": 2,
			"manifests": []map[string]any{{
				"mediaType": string(types.OCIManifestSchema1),
				"digest":    "sha256:" + manHex,
				"size":      128, // lies about on-disk size
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir2, "index.json"), idxJSON, 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, err = FetchFromLayout(dir2, "sha256:"+manHex, "amd64")
		if ie, ok := AsError(err); !ok || ie.Code != CodeBadLayer {
			t.Fatalf("FetchFromLayout(oversized manifest blob) err = %v, want %s", err, CodeBadLayer)
		}
	})
}

type lyingSizeLayer struct {
	v1.Layer
	claimed int64
}

func (l *lyingSizeLayer) Size() (int64, error) { return l.claimed, nil }

type lyingSizeImage struct {
	v1.Image
	claimed int64
}

func (i *lyingSizeImage) Layers() ([]v1.Layer, error) {
	ls, err := i.Image.Layers()
	if err != nil {
		return nil, err
	}
	out := make([]v1.Layer, len(ls))
	for idx, l := range ls {
		out[idx] = &lyingSizeLayer{Layer: l, claimed: i.claimed}
	}
	return out, nil
}

func TestFlattenEnforcesStreamingCompressedBudgetOnLyingLayerSize(t *testing.T) {
	// Random payload does not compress, so the real compressed blob exceeds 4 KiB
	// even though Size() lies and claims 10 bytes.
	raw := make([]byte, 16*1024)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		layer v1.Layer
	}{
		{name: "gzip", layer: makeGzipLayer(t, []tarItem{{hdr: tar.Header{Name: "bin/rand", Mode: 0o644}, body: string(raw)}}, types.OCILayer)},
		{name: "zstd", layer: makeZstdLayer(t, []tarItem{{hdr: tar.Header{Name: "bin/rand", Mode: 0o644}, body: string(raw)}})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			img := &lyingSizeImage{Image: makeImage(t, tc.layer), claimed: 10}
			_, err := Flatten(img, "test/lying:1", Limits{
				MaxCompressedBytes:   4096,
				MaxUncompressedBytes: 1 << 20,
			}, io.Discard)
			if ie, ok := AsError(err); !ok || ie.Code != CodeTooLarge || !strings.Contains(err.Error(), "compressed") {
				t.Fatalf("Flatten(lying %s) err = %v, want %s mentioning compressed", tc.name, err, CodeTooLarge)
			}
		})
	}
}

func TestInstallConvertedOutputsRollsBackOutPathAndPickUnpackError(t *testing.T) {
	t.Run("fresh outPath removed on rootfs install failure", func(t *testing.T) {
		dir := t.TempDir()
		tmpPath := filepath.Join(dir, ".rootfs-new.tmp")
		outPath := filepath.Join(dir, "rootfs.img")
		rfStage := filepath.Join(dir, ".rootfs-stage")
		rfDest := filepath.Join(dir, "rootfs")
		if err := os.WriteFile(tmpPath, []byte("new-ext4"), 0o444); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(rfStage, 0o700); err != nil {
			t.Fatal(err)
		}
		boom := errors.New("rootfs install boom")
		err := installConvertedOutputs(tmpPath, outPath, rfStage, rfDest, func(_, _ string) error {
			return boom
		})
		if !errors.Is(err, boom) {
			t.Fatalf("installConvertedOutputs err = %v, want %v", err, boom)
		}
		if _, serr := os.Lstat(outPath); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("outPath survived failed rootfs install: err=%v", serr)
		}
	})

	t.Run("existing outPath restored on rootfs install failure", func(t *testing.T) {
		dir := t.TempDir()
		tmpPath := filepath.Join(dir, ".rootfs-new.tmp")
		outPath := filepath.Join(dir, "rootfs.img")
		rfStage := filepath.Join(dir, ".rootfs-stage")
		rfDest := filepath.Join(dir, "rootfs")
		if err := os.WriteFile(outPath, []byte("prior-ext4"), 0o444); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(outPath, 0o600) })
		if err := os.WriteFile(tmpPath, []byte("new-ext4"), 0o444); err != nil {
			t.Fatal(err)
		}
		boom := errors.New("rootfs install boom")
		err := installConvertedOutputs(tmpPath, outPath, rfStage, rfDest, func(_, _ string) error {
			return boom
		})
		if !errors.Is(err, boom) {
			t.Fatalf("installConvertedOutputs err = %v, want %v", err, boom)
		}
		got, rerr := os.ReadFile(outPath)
		if rerr != nil || string(got) != "prior-ext4" {
			t.Fatalf("prior outPath after rollback = (%q, %v), want prior-ext4", string(got), rerr)
		}
	})

	t.Run("pickUnpackError prefers consumer error over closed pipe", func(t *testing.T) {
		closedPipe := fmt.Errorf("write tar: %w", io.ErrClosedPipe)
		extErr := errors.New("extract failed")
		if got := pickUnpackError(closedPipe, extErr); !errors.Is(got, extErr) {
			t.Fatalf("pickUnpackError = %v, want %v", got, extErr)
		}
		realFlatErr := errors.New("bad layer")
		if got := pickUnpackError(realFlatErr, extErr); !errors.Is(got, realFlatErr) {
			t.Fatalf("pickUnpackError(realFlatErr) = %v, want %v", got, realFlatErr)
		}
	})
}

func TestWriteAgentsTarDetectsChangedFileAndNeverTruncates(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "agent")
	fixedTime := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	if err := os.WriteFile(bin, []byte("0123456789"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(bin, fixedTime, fixedTime); err != nil {
		t.Fatal(err)
	}

	sources := []AgentSource{{Kind: "claude", BinaryName: "agent", BinaryPath: bin}}
	plan, _, err := collectAgentsPlan(context.Background(), sources, 1<<20, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.close()

	// Replace with a larger file after planning: writeAgentsTar must reject with errAgentsSourceChanged.
	if err := os.WriteFile(bin, []byte("0123456789-extra-bytes-appended"), 0o755); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err = writeAgentsTar(context.Background(), &out, plan)
	if !errors.Is(err, errAgentsSourceChanged) {
		t.Fatalf("writeAgentsTar(grown file) err = %v, want %v", err, errAgentsSourceChanged)
	}

	// Re-plan and replace atomically with same size and same mtime (different inode/ctime).
	plan2, _, err := collectAgentsPlan(context.Background(), sources, 1<<20, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer plan2.close()
	tmp := filepath.Join(dir, ".agent.new")
	if err := os.WriteFile(tmp, []byte("ABCDEFGHIJ-extra-bytes-appended"), 0o755); err != nil {
		t.Fatal(err)
	}
	stOld, err := os.Stat(bin)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(tmp, stOld.ModTime(), stOld.ModTime())
	if err := os.Rename(tmp, bin); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	err = writeAgentsTar(context.Background(), &out, plan2)
	if !errors.Is(err, errAgentsSourceChanged) {
		t.Fatalf("writeAgentsTar(same-size replaced inode) err = %v, want %v", err, errAgentsSourceChanged)
	}
}

func TestCollectAgentsPlanHonoursCancelAndBoundsReadDir(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "tool")
	if err := os.WriteFile(bin, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	for i := range 50 {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f-%02d.txt", i)), []byte("a"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Pre-cancelled context aborts planning immediately.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := collectAgentsPlan(ctx, []AgentSource{{
		Kind:        "codex",
		BinaryName:  "tool",
		BinaryPath:  bin,
		InstallDirs: []string{dir},
	}}, 1<<20, 1000)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("collectAgentsPlan(cancelled) err = %v, want context.Canceled", err)
	}

	// 2. Bounded ReadDir stops at remaining budget instead of reading the full directory.
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	_, err = readDirBounded(context.Background(), f, "codex", ".", 10, 5)
	if ie, ok := AsError(err); !ok || ie.Code != CodeAgentsDisk || !strings.Contains(err.Error(), "more than 10 files") {
		t.Fatalf("readDirBounded(over cap) err = %v, want %s", err, CodeAgentsDisk)
	}
}

func TestRunTar2Ext4PrefersConvertErrorOverClosedPipe(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big-bin")
	if err := os.WriteFile(big, bytes.Repeat([]byte("A"), 2<<20), 0o755); err != nil {
		t.Fatal(err)
	}
	plan, _, err := collectAgentsPlan(context.Background(), []AgentSource{{
		Kind:       "codex",
		BinaryName: "big-bin",
		BinaryPath: big,
	}}, 16<<20, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.close()

	outPath := filepath.Join(t.TempDir(), "agents.img")
	if err := os.WriteFile(outPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// Tight maxBytes forces tar2ext4.Convert to fail early and close pr while writeAgentsTar writes.
	err = runTar2Ext4(context.Background(), outPath, plan, 128<<10)
	if ie, ok := AsError(err); !ok || ie.Code != CodeAgentsDisk || !strings.Contains(err.Error(), "convert agents tar to ext4") {
		t.Fatalf("runTar2Ext4(disk too small) err = %v, want %s mentioning convert agents tar to ext4", err, CodeAgentsDisk)
	}
}

func TestPruneAgentsDisksFailsClosedOnCorruptLatest(t *testing.T) {
	store := NewStore(t.TempDir())
	agentsDir := store.AgentsDir()
	if err := os.MkdirAll(agentsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	diskA := filepath.Join(agentsDir, strings.Repeat("a", 64)+".img")
	diskB := filepath.Join(agentsDir, strings.Repeat("b", 64)+".erofs")
	if err := os.WriteFile(diskA, []byte("a"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(diskB, []byte("b"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agentsDir, "latest.json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}

	removed, err := store.PruneAgentsDisks(nil)
	if err == nil {
		t.Fatalf("PruneAgentsDisks(corrupt latest.json) succeeded (removed=%v), want error", removed)
	}
	for _, p := range []string{diskA, diskB} {
		if _, serr := os.Stat(p); serr != nil {
			t.Fatalf("PruneAgentsDisks deleted %s despite corrupt latest.json: %v", p, serr)
		}
	}
}
