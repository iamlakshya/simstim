package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestRecordRuntimeLabelConcurrentMergePreservesAllWalls(t *testing.T) {
	useTempHostDirs(t)
	if err := ensureArtefactDirs(); err != nil {
		t.Fatal(err)
	}

	makeAsset := func(kind, name, payload string) api.RuntimeAsset {
		b := []byte(payload)
		h := sha256HexBytes(b)
		if err := os.WriteFile(paths.ArtefactFile(h), b, 0o444); err != nil {
			t.Fatal(err)
		}
		return api.RuntimeAsset{Kind: kind, Name: name, SHA256: h, Size: int64(len(b))}
	}

	const label = "2026.12.0"
	a1 := makeAsset("vmm", "cloud-hypervisor", "vmm-bytes")
	a2 := makeAsset("kernel", "vmlinux", "kernel-bytes")
	a3 := makeAsset("gvisor", "runsc", "runsc-bytes")
	a4 := makeAsset("rootfs", "rootfs.erofs", "rootfs-bytes")

	for iter := range 10 {
		_ = os.Remove(paths.RuntimeLabelFile(label))
		var wg sync.WaitGroup
		errs := make(chan error, 4)
		for _, item := range []api.RuntimeAsset{a1, a2, a3, a4} {
			wg.Add(1)
			go func(it api.RuntimeAsset) {
				defer wg.Done()
				if err := recordRuntimeLabelCtx(context.Background(), label, "1.0.0", nil, []api.RuntimeAsset{it}); err != nil {
					errs <- err
				}
			}(item)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("iter %d: recordRuntimeLabelCtx: %v", iter, err)
		}

		labels, err := readStoredRuntimeLabels()
		if err != nil {
			t.Fatalf("iter %d: readStoredRuntimeLabels: %v", iter, err)
		}
		if len(labels) != 1 {
			t.Fatalf("iter %d: got %d labels, want 1", iter, len(labels))
		}
		got := map[string]bool{}
		for _, it := range labels[0].Items {
			got[it.SHA256] = true
		}
		for _, want := range []api.RuntimeAsset{a1, a2, a3, a4} {
			if !got[want.SHA256] {
				t.Fatalf("iter %d: label %s dropped item %s (%s)", iter, label, want.Name, want.SHA256[:8])
			}
		}
	}

	// A corrupt existing receipt must fail closed instead of being silently
	// overwritten with only the incoming wall's items (Codex #7).
	receiptPath := paths.RuntimeLabelFile(label)
	const corruptReceipt = "{corrupt-existing-receipt"
	if err := os.WriteFile(receiptPath, []byte(corruptReceipt), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := recordRuntimeLabelCtx(context.Background(), label, "1.0.0", nil, []api.RuntimeAsset{a1}); err == nil {
		t.Fatal("recordRuntimeLabelCtx succeeded on corrupt receipt, want error")
	}
	if got, err := os.ReadFile(receiptPath); err != nil || string(got) != corruptReceipt {
		t.Fatalf("corrupt receipt was overwritten: got=%q err=%v", got, err)
	}
}

func TestPruneRuntimeWaitsForSharedStoreLock(t *testing.T) {
	useTempHostDirs(t)
	if err := ensureArtefactDirs(); err != nil {
		t.Fatal(err)
	}

	oldTime := time.Now().Add(-3 * pruneGrace)
	unused := []byte("unused-old-artefact")
	unusedHex := sha256HexBytes(unused)
	unusedPath := paths.ArtefactFile(unusedHex)
	if err := os.WriteFile(unusedPath, unused, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(unusedPath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	unlockShared, err := lockRuntimeStore(context.Background(), false)
	if err != nil {
		t.Fatalf("lockRuntimeStore(shared): %v", err)
	}

	// Short timeout: PruneRuntime must report busy while an install holds the shared lock.
	origWait := runtimeLockWait
	runtimeLockWait = 80 * time.Millisecond
	t.Cleanup(func() { runtimeLockWait = origWait })

	if _, err := PruneRuntime(context.Background()); err == nil {
		unlockShared()
		t.Fatal("PruneRuntime succeeded while shared store lock was held")
	} else {
		var ue *proto.Error
		if !errors.As(err, &ue) || ue.Code != "busy" {
			unlockShared()
			t.Fatalf("PruneRuntime err = %v, want busy error", err)
		}
	}
	if _, err := os.Stat(unusedPath); err != nil {
		unlockShared()
		t.Fatalf("artefact deleted while shared lock held: %v", err)
	}

	// Cancelled context aborts PruneRuntime promptly while the shared lock is held.
	runtimeLockWait = 5 * time.Second
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := PruneRuntime(cctx); !errors.Is(err, context.Canceled) {
		unlockShared()
		t.Fatalf("PruneRuntime(canceled ctx) = %v, want context.Canceled", err)
	}

	// Restore longer timeout and verify PruneRuntime proceeds as soon as the shared lock releases.
	done := make(chan error, 1)
	go func() {
		_, err := PruneRuntime(context.Background())
		done <- err
	}()
	time.Sleep(60 * time.Millisecond)
	if _, err := os.Stat(unusedPath); err != nil {
		unlockShared()
		t.Fatalf("PruneRuntime deleted artefact before shared lock was released: %v", err)
	}
	unlockShared()
	if err := <-done; err != nil {
		t.Fatalf("PruneRuntime after unlock: %v", err)
	}
	if _, err := os.Stat(unusedPath); !os.IsNotExist(err) {
		t.Fatalf("expected unused artefact to be pruned after unlock, stat err = %v", err)
	}
}

func TestPruneRuntimeFailsClosedOnCorruptLabelOrManifest(t *testing.T) {
	oldTime := time.Now().Add(-3 * pruneGrace)

	setupUnused := func(t *testing.T) string {
		t.Helper()
		useTempHostDirs(t)
		if err := ensureArtefactDirs(); err != nil {
			t.Fatal(err)
		}
		b := []byte("aged-artefact")
		h := sha256HexBytes(b)
		p := paths.ArtefactFile(h)
		if err := os.WriteFile(p, b, 0o444); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("corrupt label file", func(t *testing.T) {
		p := setupUnused(t)
		if err := os.WriteFile(paths.RuntimeLabelFile("2026.12.0"), []byte("{not-json"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := PruneRuntime(context.Background()); err == nil {
			t.Fatal("PruneRuntime succeeded with corrupt runtime label file, want error")
		}
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("PruneRuntime deleted artefact despite corrupt label: %v", err)
		}
		if fixes := oldRuntimeFix(context.Background()); len(fixes) != 0 {
			t.Fatalf("oldRuntimeFix returned %v despite corrupt label, want empty", fixes)
		}
	})

	t.Run("corrupt session manifest", func(t *testing.T) {
		p := setupUnused(t)
		sessID := NewID()
		if err := os.MkdirAll(paths.SessionDir(sessID), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(paths.Manifest(sessID), []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := PruneRuntime(context.Background()); err == nil {
			t.Fatal("PruneRuntime succeeded with corrupt session manifest, want error")
		}
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("PruneRuntime deleted artefact despite corrupt manifest: %v", err)
		}
		if fixes := oldRuntimeFix(context.Background()); len(fixes) != 0 {
			t.Fatalf("oldRuntimeFix returned %v despite corrupt manifest, want empty", fixes)
		}
	})
}

func TestPruneRuntimeRetainsExtraROAgentAndAssetDigests(t *testing.T) {
	useTempHostDirs(t)
	if err := ensureArtefactDirs(); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-3 * pruneGrace)

	putOldArtefact := func(content string) (string, string) {
		b := []byte(content)
		h := sha256HexBytes(b)
		p := paths.ArtefactFile(h)
		if err := os.WriteFile(p, b, 0o444); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
		return h, p
	}

	agentHex := sha256HexBytes([]byte("extracted-agent-pkg"))
	agentDir := paths.ArtefactAgentDir("codex", agentHex)
	agentSubdir := filepath.Join(agentDir, "package")
	if err := os.MkdirAll(agentSubdir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agentSubdir, "codex"), []byte("bin"), 0o500); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(agentDir, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	extraROHex, extraROPath := putOldArtefact("extra-ro-sha256")
	assetHex, assetPath := putOldArtefact("runtime-asset-sha256")
	unusedHex, unusedPath := putOldArtefact("unused-sha256")

	m := &Manifest{
		Schema: 1,
		ID:     NewID(),
		Name:   "extra-ro-session",
		Wall: &WallRecord{
			Level:  api.LevelProcess,
			Driver: "process",
			ExtraRO: []WallMount{
				{Source: agentSubdir, Dest: "/opt/codex", ReadOnly: true},
				{Source: extraROPath, Dest: "/opt/bin/tool", ReadOnly: true},
			},
			RuntimeAssets: []api.RuntimeAsset{
				{Kind: "rootfs", Name: "root", SHA256: assetHex, Size: 20},
			},
		},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	// Stray non-ID and dot-prefixed directories with corrupt manifests must be ignored via listSessionIDs.
	for _, stray := range []string{"not-an-id", ".staging-tmp"} {
		strayDir := filepath.Join(paths.SessionsDir(), stray)
		if err := os.MkdirAll(strayDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(strayDir, "manifest.json"), []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	removed, err := PruneRuntime(context.Background())
	if err != nil {
		t.Fatalf("PruneRuntime: %v", err)
	}
	if len(removed) != 1 || removed[0] != unusedHex {
		t.Fatalf("PruneRuntime removed = %v, want [%s]", removed, unusedHex)
	}
	for _, kept := range []string{agentDir, extraROPath, assetPath} {
		if _, err := os.Stat(kept); err != nil {
			t.Errorf("expected %s to be retained (extraROHex=%s): %v", kept, extraROHex[:8], err)
		}
	}
	if _, err := os.Stat(unusedPath); !os.IsNotExist(err) {
		t.Errorf("expected %s to be pruned, stat err = %v", unusedPath, err)
	}
}

func TestOldRuntimeFixQuotesPathsWithSpacesAndMetacharacters(t *testing.T) {
	base := t.TempDir()
	tricky := filepath.Join(base, "dir with 'quote' ; echo pwned")
	t.Setenv("XDG_DATA_HOME", filepath.Join(tricky, "data"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(tricky, "cache"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tricky, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tricky, "config"))
	if err := ensureArtefactDirs(); err != nil {
		t.Fatal(err)
	}

	oldTime := time.Now().Add(-3 * pruneGrace)
	b := []byte("tricky-old")
	h := sha256HexBytes(b)
	p := paths.ArtefactFile(h)
	if err := os.WriteFile(p, b, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	fixes := oldRuntimeFix(context.Background())
	if len(fixes) != 1 {
		t.Fatalf("oldRuntimeFix len = %d, want 1", len(fixes))
	}
	wantCmd := "rm -rf -- " + shellQuote(p)
	if fixes[0].Command != wantCmd {
		t.Fatalf("oldRuntimeFix Command = %q, want %q", fixes[0].Command, wantCmd)
	}
	if !strings.Contains(fixes[0].Command, `'\''quote'\''`) {
		t.Fatalf("expected single quotes to be shell-escaped in %q", fixes[0].Command)
	}
}

func TestPruneRuntimeFailsClosedOnSelfExeError(t *testing.T) {
	useTempHostDirs(t)
	if err := ensureArtefactDirs(); err != nil {
		t.Fatal(err)
	}
	toolsDir := paths.ToolsImagesDir()
	if err := os.MkdirAll(toolsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-3 * pruneGrace)
	imgPath := filepath.Join(toolsDir, "tools-"+strings.Repeat("a", 64)+".erofs")
	if err := os.WriteFile(imgPath, []byte("tools-image"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(imgPath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	origSelfExe := selfExe
	t.Cleanup(func() { selfExe = origSelfExe })
	selfExe = func() (string, error) {
		return "", errors.New("proc self exe unreadable")
	}

	if _, err := PruneRuntime(context.Background()); err == nil || !strings.Contains(err.Error(), "locate running helper") {
		t.Fatalf("PruneRuntime(selfExe error) = %v, want locate running helper error", err)
	}
	if _, err := os.Stat(imgPath); err != nil {
		t.Fatalf("PruneRuntime deleted tools image despite selfExe failure: %v", err)
	}
}

func TestPruneRuntimeOmitsFailedRemovalsAndOldRuntimeFixMeasuresDirs(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses parent directory write permission checks")
	}
	useTempHostDirs(t)
	if err := ensureArtefactDirs(); err != nil {
		t.Fatal(err)
	}

	oldTime := time.Now().Add(-3 * pruneGrace)
	staleHex := strings.Repeat("e", 64)
	staleDir := paths.ArtefactAgentDir("codex", staleHex)
	if err := os.MkdirAll(staleDir, 0o700); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 2_500_000)
	if err := os.WriteFile(filepath.Join(staleDir, "codex"), payload, 0o555); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(staleDir, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	// oldRuntimeFix must count directory contents (~2.5 MB), not just the 4 KiB inode.
	fixes := oldRuntimeFix(context.Background())
	if len(fixes) != 1 || !strings.Contains(fixes[0].Problem, "2.5 MB") {
		t.Fatalf("oldRuntimeFix = %+v, want problem mentioning 2.5 MB", fixes)
	}

	// Lock the parent directory so removing staleDir fails, while a separate
	// artefact file succeeds: only the actually removed file is returned.
	okBytes := []byte("removable-old")
	okHex := sha256HexBytes(okBytes)
	okPath := paths.ArtefactFile(okHex)
	if err := os.WriteFile(okPath, okBytes, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(okPath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	parentDir := filepath.Dir(staleDir)
	if err := os.Chmod(parentDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(parentDir, 0o700) })

	removed, err := PruneRuntime(context.Background())
	if err == nil {
		t.Fatal("PruneRuntime succeeded despite unwritable parent dir")
	}
	if len(removed) != 1 || removed[0] != okHex {
		t.Fatalf("PruneRuntime removed = %v, want only [%s] (must omit failed %s)", removed, okHex, staleHex)
	}
}
