package host

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestLauncherStoreRefreshesStaleEntriesAndSlotScanFailsClosed(t *testing.T) {
	t.Run("stale_store_entry_calls_op_store_for_mtime_refresh", func(t *testing.T) {
		storeDir := t.TempDir()
		origStoreDir := launcherStoreDirFunc
		origNow := launcherNowFunc
		launcherStoreDirFunc = func() string { return storeDir }
		now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
		launcherNowFunc = func() time.Time { return now }
		t.Cleanup(func() {
			launcherStoreDirFunc = origStoreDir
			launcherNowFunc = origNow
		})

		srcFile := filepath.Join(t.TempDir(), "asset.bin")
		if err := os.WriteFile(srcFile, []byte("asset-bytes"), 0o600); err != nil {
			t.Fatal(err)
		}
		sha, _, err := FileSHA256(srcFile)
		if err != nil {
			t.Fatalf("FileSHA256: %v", err)
		}
		cached := filepath.Join(storeDir, sha)
		if err := os.WriteFile(cached, []byte("asset-bytes"), 0o444); err != nil {
			t.Fatal(err)
		}

		var storeCalls int
		restore := SetSeparateAccountsForTest(true, func(_ context.Context, _ []byte, _ io.Reader) (LauncherResp, error) {
			storeCalls++
			return LauncherResp{OK: true, SHA256: sha}, nil
		})
		t.Cleanup(restore)

		// Fresh entry (10m old < 30m refresh age): fast-path skips OpStore.
		freshTime := now.Add(-10 * time.Minute)
		if err := os.Chtimes(cached, freshTime, freshTime); err != nil {
			t.Fatal(err)
		}
		if err := LauncherStore(context.Background(), srcFile, sha); err != nil {
			t.Fatalf("LauncherStore(fresh): %v", err)
		}
		if storeCalls != 0 {
			t.Fatalf("fresh store entry triggered %d OpStore calls, want 0", storeCalls)
		}

		// Stale entry (45m old >= 30m refresh age): must call OpStore to refresh mtime under .store.lock.
		staleTime := now.Add(-45 * time.Minute)
		if err := os.Chtimes(cached, staleTime, staleTime); err != nil {
			t.Fatal(err)
		}
		if err := LauncherStore(context.Background(), srcFile, sha); err != nil {
			t.Fatalf("LauncherStore(stale): %v", err)
		}
		if storeCalls != 1 {
			t.Fatalf("stale store entry triggered %d OpStore calls, want 1", storeCalls)
		}
	})

	t.Run("corrupt_manifest_fails_slot_admission_closed", func(t *testing.T) {
		root := t.TempDir()
		t.Setenv("HOME", root)
		t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(root, "data"))
		t.Setenv("XDG_RUNTIME_DIR", t.TempDir())

		if err := paths.EnsurePrivateDir(paths.SessionDir("corrupt2")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(paths.Manifest("corrupt2"), []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		restore := SetSeparateAccountsForTest(true, func(_ context.Context, _ []byte, _ io.Reader) (LauncherResp, error) {
			return LauncherResp{OK: true, Slots: make([]LauncherSlotInfo, 16)}, nil
		})
		t.Cleanup(restore)

		m := &Manifest{
			ID:       "newvm234",
			HostName: "slotbox",
			Wall:     &WallRecord{Level: api.LevelMicroVM, Driver: "chv", OwnAccount: true},
		}
		var pe *proto.Error
		if err := checkSlotAdmission(m); !errors.As(err, &pe) || pe.Code != api.CodeLauncherRefused {
			t.Fatalf("checkSlotAdmission(corrupt manifest) = %v, want launcher_refused", err)
		}
	})
}

func TestHost2LauncherStoreValidatesDigestAndExecRequiresAbsoluteSudo(t *testing.T) {
	// Invalid/relative digests must be rejected before os.Lstat or launcher invocation.
	called := false
	restore := SetSeparateAccountsForTest(true, func(_ context.Context, _ []byte, _ io.Reader) (LauncherResp, error) {
		called = true
		return LauncherResp{OK: true}, nil
	})
	defer restore()

	f := filepath.Join(t.TempDir(), "artefact.bin")
	if err := os.WriteFile(f, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "../etc/passwd", "not-hex", strings.Repeat("g", 64)} {
		if err := LauncherStore(context.Background(), f, bad); err == nil {
			t.Errorf("LauncherStore(%q) succeeded, want validation error", bad)
		}
	}
	if called {
		t.Fatal("LauncherStore called launcher for invalid digests")
	}

	// defaultLauncherExec rejects relative or missing sudo path without PATH lookup.
	oldSudo := launcherSudoPath
	t.Cleanup(func() { launcherSudoPath = oldSudo })
	launcherSudoPath = "sudo"
	if _, err := defaultLauncherExec(context.Background(), []byte(`{"op":"slots"}`), nil); err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("defaultLauncherExec(relative sudo) = %v, want absolute-path error", err)
	}
	launcherSudoPath = filepath.Join(t.TempDir(), "no-such-sudo")
	if _, err := defaultLauncherExec(context.Background(), []byte(`{"op":"slots"}`), nil); err == nil {
		t.Fatal("defaultLauncherExec(missing sudo) succeeded, want error")
	}
}
