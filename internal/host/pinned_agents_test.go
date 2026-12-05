package host

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func setupArtefactTestEnv(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	origAllow := allowInsecureRuntimeURL
	allowInsecureRuntimeURL = true
	t.Cleanup(func() { allowInsecureRuntimeURL = origAllow })
	return home
}

func makeTestTarGz(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, data := range entries {
		hdr := &tar.Header{
			Name:     name,
			Mode:     0o755,
			Size:     int64(len(data)),
			Typeflag: tar.TypeReg,
			ModTime:  time.Unix(1700000000, 0).UTC(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func sri512(b []byte) string {
	sum := sha512.Sum512(b)
	return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
}

func TestEnsurePinnedAgentBinaryTarGzAndNPMWithCacheAndTamperRejection(t *testing.T) {
	setupArtefactTestEnv(t)

	binPayload := []byte("#!/bin/sh\necho pinned-claude-2.1.326\n")
	tgzPayload := makeTestTarGz(t, map[string][]byte{
		"codex-x86_64-unknown-linux-musl": []byte("#!/bin/sh\necho pinned-codex-0.172.0\n"),
	})
	npmPayload := makeTestTarGz(t, map[string][]byte{
		"package/bundle/gemini.js":    []byte("#!/usr/bin/env node\nconsole.log('pinned-gemini')\n"),
		"package/bundle/chunk-abc.js": []byte("export const ok = true;\n"),
	})

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/claude":
			_, _ = w.Write(binPayload)
		case "/codex.tar.gz":
			_, _ = w.Write(tgzPayload)
		case "/gemini.tgz":
			_, _ = w.Write(npmPayload)
		case "/tampered":
			_, _ = w.Write(bytes.Repeat([]byte("X"), len(binPayload)))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 1. Standalone binary (Claude Code pattern): downloaded into artefacts/sha256/<hex>
	// and reused on second call without hitting the server again.
	claudeAg := agents.Agent{
		Kind: "claude", Title: "Claude Code", Binaries: []string{"claude"},
		Release: &agents.Release{
			Kind: "claude", Version: "2.1.326", Format: agents.ReleaseBinary, Binary: "claude",
			Platforms: map[string]agents.ReleaseAsset{
				"linux/" + runtime.GOARCH: {
					URL:    srv.URL + "/claude",
					SHA256: sha256Hex(binPayload),
					Size:   int64(len(binPayload)),
				},
			},
		},
	}
	pa1, err := EnsurePinnedAgent(ctx, claudeAg, runtime.GOARCH)
	if err != nil {
		t.Fatalf("EnsurePinnedAgent(binary): %v", err)
	}
	if pa1.BinaryPath != paths.ArtefactFile(sha256Hex(binPayload)) {
		t.Fatalf("binary path = %q, want %q", pa1.BinaryPath, paths.ArtefactFile(sha256Hex(binPayload)))
	}
	if hits.Load() != 1 {
		t.Fatalf("server hits after first binary fetch = %d, want 1", hits.Load())
	}
	if _, err := EnsurePinnedAgent(ctx, claudeAg, runtime.GOARCH); err != nil {
		t.Fatalf("EnsurePinnedAgent(binary cache hit): %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("binary cache hit unexpectedly re-downloaded (hits=%d)", hits.Load())
	}

	// 2. Tar.gz release (Codex pattern): archive verified in artefacts/sha256,
	// pinned member extracted and verified under artefacts/agents/codex/<sha256>/.
	codexAg := agents.Agent{
		Kind: "codex", Title: "Codex", Binaries: []string{"codex"},
		Release: &agents.Release{
			Kind: "codex", Version: "0.172.0", Format: agents.ReleaseTarGz, Binary: "codex",
			Platforms: map[string]agents.ReleaseAsset{
				"linux/" + runtime.GOARCH: {
					URL:           srv.URL + "/codex.tar.gz",
					SHA256:        sha256Hex(tgzPayload),
					Size:          int64(len(tgzPayload)),
					ArchiveMember: "codex-x86_64-unknown-linux-musl",
				},
			},
		},
	}
	pa2, err := EnsurePinnedAgent(ctx, codexAg, runtime.GOARCH)
	if err != nil {
		t.Fatalf("EnsurePinnedAgent(tar.gz): %v", err)
	}
	gotCodex, err := os.ReadFile(pa2.BinaryPath)
	if err != nil || !strings.Contains(string(gotCodex), "pinned-codex-0.172.0") {
		t.Fatalf("extracted codex binary = %q, err=%v", gotCodex, err)
	}

	// Tampering with extracted binary triggers automatic re-verification & clean
	// re-extraction from the verified cached archive without hitting network.
	hitsBeforeTamper := hits.Load()
	_ = os.Chmod(pa2.BinaryPath, 0o600)
	if err := os.WriteFile(pa2.BinaryPath, []byte("evil-tampered"), 0o755); err != nil {
		t.Fatal(err)
	}
	pa2Again, err := EnsurePinnedAgent(ctx, codexAg, runtime.GOARCH)
	if err != nil {
		t.Fatalf("EnsurePinnedAgent(tar.gz recover): %v", err)
	}
	gotCodex2, _ := os.ReadFile(pa2Again.BinaryPath)
	if !strings.Contains(string(gotCodex2), "pinned-codex-0.172.0") {
		t.Fatalf("tampered extracted binary was not replaced: %q", gotCodex2)
	}
	if hits.Load() != hitsBeforeTamper {
		t.Fatalf("recovering extracted binary unexpectedly hit network")
	}

	// 3. NPM tarball (Gemini CLI pattern): verified by SHA-256 + sha512 SRI
	// integrity, package extracted read-only, launcher wrapper created.
	geminiAg := agents.Agent{
		Kind: "gemini", Title: "Gemini CLI", Binaries: []string{"gemini"},
		Release: &agents.Release{
			Kind: "gemini", Version: "0.71.1", Format: agents.ReleaseNPM, Binary: "gemini",
			Tarball: &agents.ReleaseAsset{
				URL:        srv.URL + "/gemini.tgz",
				SHA256:     sha256Hex(npmPayload),
				Integrity:  sri512(npmPayload),
				Size:       int64(len(npmPayload)),
				Entrypoint: "package/bundle/gemini.js",
			},
		},
	}
	pa3, err := EnsurePinnedAgent(ctx, geminiAg, runtime.GOARCH)
	if err != nil {
		t.Fatalf("EnsurePinnedAgent(npm): %v", err)
	}
	if pa3.PackageDir == "" || pa3.EntryRel != "bundle/gemini.js" {
		t.Fatalf("unexpected npm PinnedAgent: %+v", pa3)
	}
	wrapperBytes, err := os.ReadFile(pa3.BinaryPath)
	if err != nil || !strings.Contains(string(wrapperBytes), "exec /opt/agents/pkg/gemini/bundle/gemini.js") {
		t.Fatalf("npm wrapper = %q, err=%v", wrapperBytes, err)
	}
	if _, err := os.Stat(filepath.Join(pa3.PackageDir, "bundle", "chunk-abc.js")); err != nil {
		t.Fatalf("npm chunk missing: %v", err)
	}

	// 4. Tampered download fails closed with digest_mismatch and leaves nothing
	// in artefacts/sha256/.
	badAg := claudeAg
	badRel := *claudeAg.Release
	badSHA := strings.Repeat("b", 64)
	badRel.Platforms = map[string]agents.ReleaseAsset{
		"linux/" + runtime.GOARCH: {
			URL:    srv.URL + "/tampered",
			SHA256: badSHA,
			Size:   int64(len(binPayload)),
		},
	}
	badAg.Release = &badRel
	_, err = EnsurePinnedAgent(ctx, badAg, runtime.GOARCH)
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "digest_mismatch" || pe.Hint == "" {
		t.Fatalf("tampered download err = %#v, want digest_mismatch with Hint", err)
	}
	if _, statErr := os.Stat(paths.ArtefactFile(badSHA)); !os.IsNotExist(statErr) {
		t.Fatalf("tampered artefact leaked into cache: %v", statErr)
	}

	// 5. Wrong SRI integrity fails closed even when SHA-256 matches.
	badSRI := geminiAg
	badSRIRel := *geminiAg.Release
	badSRIAsset := *geminiAg.Release.Tarball
	badSRIAsset.SHA256 = sha256Hex(npmPayload)
	badSRIAsset.Integrity = "sha512-" + strings.Repeat("A", 86) + "=="
	// Remove already-cached npm tarball so download runs with bad SRI.
	_ = os.Remove(paths.ArtefactFile(sha256Hex(npmPayload)))
	badSRIRel.Tarball = &badSRIAsset
	badSRI.Release = &badSRIRel
	_, err = EnsurePinnedAgent(ctx, badSRI, runtime.GOARCH)
	if !errors.As(err, &pe) || pe.Code != "digest_mismatch" {
		t.Fatalf("wrong SRI integrity err = %#v, want digest_mismatch", err)
	}

	// 6. Unpinned agent fails closed with agent_unpinned + Try hint.
	unpinned, ok := agents.Find("aider")
	if !ok {
		t.Fatal("aider missing")
	}
	_, err = EnsurePinnedAgent(ctx, unpinned, runtime.GOARCH)
	if !errors.As(err, &pe) || pe.Code != "agent_unpinned" || pe.Hint == "" {
		t.Fatalf("unpinned agent err = %#v, want agent_unpinned with Hint", err)
	}
}

func TestPruneRuntimeRetainsPinnedAgentArtefactsAndPrunesOldExtractedDirs(t *testing.T) {
	setupArtefactTestEnv(t)
	if err := ensureArtefactDirs(); err != nil {
		t.Fatal(err)
	}

	pinnedHex := agents.PinnedSHA256Hexes()[0]
	pinnedFile := paths.ArtefactFile(pinnedHex)
	if err := os.WriteFile(pinnedFile, []byte("pinned"), 0o444); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-3 * time.Hour)
	_ = os.Chtimes(pinnedFile, oldTime, oldTime)

	staleHex := strings.Repeat("f", 64)
	staleDir := paths.ArtefactAgentDir("codex", staleHex)
	if err := os.MkdirAll(staleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staleDir, "codex"), []byte("old"), 0o555); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(staleDir, oldTime, oldTime)

	removed, err := PruneRuntime(context.Background())
	if err != nil {
		t.Fatalf("PruneRuntime: %v", err)
	}
	if _, err := os.Stat(pinnedFile); err != nil {
		t.Fatalf("PruneRuntime deleted active pinned agent artefact %s: %v", pinnedHex, err)
	}
	if _, err := os.Stat(staleDir); !os.IsNotExist(err) {
		t.Fatalf("PruneRuntime kept stale extracted agent dir %s: err=%v", staleDir, err)
	}
	if !slices.Contains(removed, staleHex) {
		t.Errorf("PruneRuntime removed = %v, want %s", removed, staleHex)
	}
}

func TestRemoveArtefactEntryPropagatesDirRemovalError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses parent directory write permission checks")
	}
	parent := filepath.Join(t.TempDir(), "locked-parent")
	target := filepath.Join(parent, "stale-agent-dir")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "bin"), []byte("x"), 0o555); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0o700) })

	if err := removeArtefactEntry(target); err == nil {
		t.Fatalf("removeArtefactEntry(%s) = nil under read-only parent, want error", target)
	}
}
