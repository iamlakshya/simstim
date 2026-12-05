//go:build !windows

// These tests run the real host side over a local /bin/sh transport, which runs
// on Linux and macOS only.

package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supply"
)

func TestUpgradeRuntimeOnUseOwnAndSharedHosts(t *testing.T) {
	oldAllow := allowInsecureClientRuntimeURL
	allowInsecureClientRuntimeURL = true
	t.Cleanup(func() { allowInsecureClientRuntimeURL = oldAllow })

	payload := []byte("fake-vmm-binary-v51.1")
	hexSHA := runtimeTestSHA(payload)
	oldPayload := []byte("older-client-vmm-v50.0")
	oldSHA := runtimeTestSHA(oldPayload)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	manifest := api.RuntimeManifest{
		Release: "0.2.0",
		Runtime: "2026.11.29",
		Items: []api.RuntimeAsset{{
			Kind: supply.KindVMM, Name: "cloud-hypervisor", Arch: "arm64",
			Version: "51.1", URL: srv.URL + "/ch", SHA256: hexSHA, Size: int64(len(payload)),
		}},
	}

	t.Run("own host upgrades silently and keeps older runtime files alongside", func(t *testing.T) {
		conn, tr := dialLocalBridge(t)
		// Seed an older client's runtime file to prove upgrades keep it intact.
		if err := paths.EnsurePrivateDir(paths.ArtefactsSHA256Dir()); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(paths.ArtefactFile(oldSHA), oldPayload, 0o600); err != nil {
			t.Fatal(err)
		}

		h := Host{Name: "ownbox", Prepared: &HostPrepared{Arch: "arm64"}}
		var out bytes.Buffer
		confirmCalled := false
		res, err := UpgradeRuntimeOnUse(context.Background(), conn, UpgradeRuntimeOptions{
			Host:      h,
			WallLevel: api.LevelMicroVM,
			Manifest:  manifest,
			Out:       &out,
			Confirm: func([]api.RuntimeAsset) (bool, error) {
				confirmCalled = true
				return true, nil
			},
			EnsureOptions: EnsureRuntimeOptions{
				Mode:       api.ImagesFetchLaptop,
				Transport:  tr,
				HTTPClient: srv.Client(),
				CacheDir:   t.TempDir(),
			},
		})
		if err != nil {
			t.Fatalf("UpgradeRuntimeOnUse(own): %v", err)
		}
		if confirmCalled {
			t.Fatal("own host should not call Confirm")
		}
		if !res.Upgraded || res.MissingBefore != 1 {
			t.Fatalf("res = %+v, want Upgraded=true MissingBefore=1", res)
		}
		if !strings.Contains(out.String(), "Updating runtime on ownbox (1 file)") {
			t.Fatalf("progress output = %q", out.String())
		}
		if _, err := os.Stat(paths.ArtefactFile(oldSHA)); err != nil {
			t.Fatalf("older client's runtime file was removed: %v", err)
		}
		if _, err := os.Stat(paths.ArtefactFile(hexSHA)); err != nil {
			t.Fatalf("new runtime file was not installed: %v", err)
		}
		// Second call is a fast no-op.
		out.Reset()
		res2, err := UpgradeRuntimeOnUse(context.Background(), conn, UpgradeRuntimeOptions{
			Host:      h,
			WallLevel: api.LevelMicroVM,
			Manifest:  manifest,
			Out:       &out,
			EnsureOptions: EnsureRuntimeOptions{
				Mode: api.ImagesFetchLaptop, Transport: tr, HTTPClient: srv.Client(), CacheDir: t.TempDir(),
			},
		})
		if err != nil || res2.Upgraded || !res2.Checked || out.Len() != 0 {
			t.Fatalf("second UpgradeRuntimeOnUse = %+v, err=%v, out=%q", res2, err, out.String())
		}
	})

	t.Run("shared host requires confirmation and fails when non-interactive", func(t *testing.T) {
		conn, tr := dialLocalBridge(t)
		h := Host{
			Name:     "e2bbox",
			Machine:  &Machine{Provider: "e2b", ID: "sbx-1"},
			Prepared: &HostPrepared{Arch: "arm64"},
		}

		// Non-interactive (nil Confirm) -> needs_answer / KindNeedsAnswer.
		_, err := UpgradeRuntimeOnUse(context.Background(), conn, UpgradeRuntimeOptions{
			Host:      h,
			WallLevel: api.LevelMicroVM,
			Manifest:  manifest,
			EnsureOptions: EnsureRuntimeOptions{
				Mode: api.ImagesFetchLaptop, Transport: tr, HTTPClient: srv.Client(), CacheDir: t.TempDir(),
			},
		})
		var ue *UserError
		if !errors.As(err, &ue) || ue.Code != "needs_answer" || ue.Kind != KindNeedsAnswer {
			t.Fatalf("shared host nil confirm = %v, want needs_answer KindNeedsAnswer", err)
		}

		// Declined Confirm -> cancelled.
		_, err = UpgradeRuntimeOnUse(context.Background(), conn, UpgradeRuntimeOptions{
			Host:      h,
			WallLevel: api.LevelMicroVM,
			Manifest:  manifest,
			Confirm:   func([]api.RuntimeAsset) (bool, error) { return false, nil },
		})
		if !errors.As(err, &ue) || ue.Kind != KindCancelled {
			t.Fatalf("shared host declined = %v, want KindCancelled", err)
		}

		// Accepted Confirm -> installs.
		res, err := UpgradeRuntimeOnUse(context.Background(), conn, UpgradeRuntimeOptions{
			Host:      h,
			WallLevel: api.LevelMicroVM,
			Manifest:  manifest,
			Confirm:   func([]api.RuntimeAsset) (bool, error) { return true, nil },
			EnsureOptions: EnsureRuntimeOptions{
				Mode: api.ImagesFetchLaptop, Transport: tr, HTTPClient: srv.Client(), CacheDir: t.TempDir(),
			},
		})
		if err != nil || !res.Upgraded {
			t.Fatalf("shared host accepted = %+v, err=%v", res, err)
		}
	})
}

func TestUpgradeRuntimeOnUsePartialWallsPreserveBothAcrossPrune(t *testing.T) {
	oldAllow := allowInsecureClientRuntimeURL
	allowInsecureClientRuntimeURL = true
	t.Cleanup(func() { allowInsecureClientRuntimeURL = oldAllow })

	vmmPayload := []byte("fake-vmm-v55")
	gvPayload := []byte("fake-runsc-20261123")
	vmmSHA := runtimeTestSHA(vmmPayload)
	gvSHA := runtimeTestSHA(gvPayload)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ch":
			_, _ = w.Write(vmmPayload)
		case "/runsc":
			_, _ = w.Write(gvPayload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	const fullLabel = "chv55.0-gv20261123.1"
	manifest := api.RuntimeManifest{
		Release: "0.2.0",
		Runtime: fullLabel,
		Items: []api.RuntimeAsset{
			{Kind: supply.KindVMM, Name: "cloud-hypervisor", Arch: "arm64", Version: "55.0", URL: srv.URL + "/ch", SHA256: vmmSHA, Size: int64(len(vmmPayload))},
			{Kind: supply.KindGVisor, Name: "runsc", Arch: "arm64", Version: "20261123.1", URL: srv.URL + "/runsc", SHA256: gvSHA, Size: int64(len(gvPayload))},
		},
	}

	conn, tr := dialLocalBridge(t)
	h := Host{Name: "ownbox", Prepared: &HostPrepared{Arch: "arm64"}}
	cacheDir := t.TempDir()

	// 1. Partial upgrade for microvm on fresh host: installs VMM, uses wall-scoped
	// label (does not prematurely claim fullLabel before runsc is present).
	res1, err := UpgradeRuntimeOnUse(context.Background(), conn, UpgradeRuntimeOptions{
		Host:      h,
		WallLevel: api.LevelMicroVM,
		Manifest:  manifest,
		EnsureOptions: EnsureRuntimeOptions{
			Mode: api.ImagesFetchLaptop, Transport: tr, HTTPClient: srv.Client(), CacheDir: cacheDir,
		},
	})
	if err != nil || !res1.Upgraded {
		t.Fatalf("microvm upgrade = %+v, err=%v", res1, err)
	}
	st1, err := conn.RuntimeStatus(context.Background())
	if err != nil {
		t.Fatalf("RuntimeStatus after microvm: %v", err)
	}
	if slices.Contains(st1.Runtimes, fullLabel) {
		t.Fatalf("Runtimes prematurely listed full label %q before gvisor installed: %v", fullLabel, st1.Runtimes)
	}

	// 2. Partial upgrade for gvisor: now both walls' files are present, so the
	// full label receipt records BOTH digests.
	res2, err := UpgradeRuntimeOnUse(context.Background(), conn, UpgradeRuntimeOptions{
		Host:      h,
		WallLevel: api.LevelGVisor,
		Manifest:  manifest,
		EnsureOptions: EnsureRuntimeOptions{
			Mode: api.ImagesFetchLaptop, Transport: tr, HTTPClient: srv.Client(), CacheDir: cacheDir,
		},
	})
	if err != nil || !res2.Upgraded {
		t.Fatalf("gvisor upgrade = %+v, err=%v", res2, err)
	}
	st2, err := conn.RuntimeStatus(context.Background())
	if err != nil {
		t.Fatalf("RuntimeStatus after gvisor: %v", err)
	}
	if !slices.Contains(st2.Runtimes, fullLabel) {
		t.Fatalf("Runtimes missing full label %q after both walls installed: %v", fullLabel, st2.Runtimes)
	}

	rawLabel, err := os.ReadFile(paths.RuntimeLabelFile(fullLabel))
	if err != nil {
		t.Fatalf("read full label receipt: %v", err)
	}
	var rec api.StoredRuntimeLabel
	if err := json.Unmarshal(rawLabel, &rec); err != nil {
		t.Fatalf("decode full label receipt: %v", err)
	}
	var gotSHAs []string
	for _, it := range rec.Items {
		gotSHAs = append(gotSHAs, it.SHA256)
	}
	if !slices.Contains(gotSHAs, vmmSHA) || !slices.Contains(gotSHAs, gvSHA) {
		t.Fatalf("full label receipt missing a wall digest: got %v, want %s and %s", gotSHAs, vmmSHA, gvSHA)
	}

	// Age both artefacts past pruneGrace and verify PruneRuntime retains both.
	oldTime := time.Now().Add(-2 * time.Hour)
	for _, sha := range []string{vmmSHA, gvSHA} {
		if err := os.Chtimes(paths.ArtefactFile(sha), oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
	}
	if pruned, err := host.PruneRuntime(context.Background()); err != nil || len(pruned) != 0 {
		t.Fatalf("PruneRuntime after both walls installed = %v, err=%v; want none pruned", pruned, err)
	}
	for _, sha := range []string{vmmSHA, gvSHA} {
		if _, err := os.Stat(paths.ArtefactFile(sha)); err != nil {
			t.Fatalf("artefact %s missing after PruneRuntime: %v", sha[:8], err)
		}
	}
}

func TestUpgradeRuntimeOnUseSkipsDownloadWhenHostDraining(t *testing.T) {
	oldAllow := allowInsecureClientRuntimeURL
	allowInsecureClientRuntimeURL = true
	t.Cleanup(func() { allowInsecureClientRuntimeURL = oldAllow })

	var hits atomic.Int32
	payload := []byte("should-not-download")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	conn, tr := dialLocalBridge(t)
	if err := paths.EnsurePrivateDir(paths.StateDir()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.DrainFile(), []byte(`{"reason":"reboot","since":"2026-11-29T12:00:00Z"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	manifest := api.RuntimeManifest{
		Release: "0.2.0",
		Runtime: "2026.11.29",
		Items: []api.RuntimeAsset{{
			Kind: supply.KindVMM, Name: "cloud-hypervisor", Arch: "arm64",
			Version: "55.0", URL: srv.URL + "/ch", SHA256: runtimeTestSHA(payload), Size: int64(len(payload)),
		}},
	}
	h := Host{Name: "drainbox", Prepared: &HostPrepared{Arch: "arm64"}}
	_, err := UpgradeRuntimeOnUse(context.Background(), conn, UpgradeRuntimeOptions{
		Host:      h,
		WallLevel: api.LevelMicroVM,
		Manifest:  manifest,
		EnsureOptions: EnsureRuntimeOptions{
			Mode: api.ImagesFetchLaptop, Transport: tr, HTTPClient: srv.Client(), CacheDir: t.TempDir(),
		},
	})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "draining" || !strings.Contains(ue.Msg, "drainbox is draining (reboot)") {
		t.Fatalf("UpgradeRuntimeOnUse while draining = %v, want draining error", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("downloaded %d file(s) despite host draining", hits.Load())
	}
}
