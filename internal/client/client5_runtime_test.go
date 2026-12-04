package client

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/supply"
)

func TestEnsureRuntimeInheritsConnStore(t *testing.T) {
	oldAllow := allowInsecureClientRuntimeURL
	allowInsecureClientRuntimeURL = true
	t.Cleanup(func() { allowInsecureClientRuntimeURL = oldAllow })

	// DefaultStore specifies images.fetch = "host" and a distinct cache dir.
	sshDirs(t)
	def := DefaultStore()
	if err := os.MkdirAll(def.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(def.SettingsPath(), []byte("[images]\nfetch = \"host\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Injected conn.Store specifies images.fetch = "laptop" and its own cache dir.
	st := newIsolatedTestStore(t)
	if err := os.MkdirAll(st.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(st.SettingsPath(), []byte("[images]\nfetch = \"laptop\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	payload := []byte("runtime-payload-for-conn-store")
	sha := runtimeTestSHA(payload)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	var hostFetchCalled atomic.Bool
	conn := dialStubBridgeConn(t, "storebox", []string{"runtime"}, func(req proto.Request) (any, *proto.Error) {
		switch req.Op {
		case api.OpRuntimeStatus:
			return api.RuntimeStatusResult{Files: map[string]int64{}}, nil
		case api.OpRuntimeFetch:
			hostFetchCalled.Store(true)
			return nil, &proto.Error{Code: "runtime_fetch_failed", Message: "should not use host fetch"}
		case api.OpRuntimeInstall:
			return api.RuntimeInstallResult{Installed: []api.RuntimeInstalledFile{{SHA256: sha}}}, nil
		default:
			return nil, &proto.Error{Code: "bad_request", Message: "unexpected op " + req.Op}
		}
	})
	conn.Store = st

	manifest := api.RuntimeManifest{
		Release: "0.2.0",
		Runtime: "2026.12.04",
		Items: []api.RuntimeAsset{{
			Kind: supply.KindVMM, Name: "cloud-hypervisor", Arch: "amd64",
			Version: "55.0", URL: srv.URL + "/ch", SHA256: sha, Size: int64(len(payload)),
		}},
	}

	tr := &stubUploadTransport{}
	_, err := EnsureRuntime(context.Background(), conn, EnsureRuntimeOptions{
		Arch:       "amd64",
		Manifest:   manifest,
		Transport:  tr,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("EnsureRuntime: %v", err)
	}
	if hostFetchCalled.Load() {
		t.Fatal("EnsureRuntime read images.fetch=host from DefaultStore instead of conn.Store")
	}
	wantCached := filepath.Join(st.RuntimeCacheDir(), sha)
	if _, err := os.Stat(wantCached); err != nil {
		t.Fatalf("expected runtime artefact cached under conn.Store (%s): %v", wantCached, err)
	}
	defCached := filepath.Join(def.RuntimeCacheDir(), sha)
	if _, err := os.Stat(defCached); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("runtime artefact leaked into DefaultStore cache (%s): %v", defCached, err)
	}
}

type stubUploadTransport struct{}

func (s *stubUploadTransport) Run(_ context.Context, remote string, _ io.Reader) ([]byte, error) {
	if _, after, ok := strings.Cut(remote, "; echo "); ok {
		return []byte(after + "\n"), nil
	}
	return nil, nil
}
func (s *stubUploadTransport) Start(context.Context, string) (Proc, error) {
	return nil, errors.New("unused")
}
func (s *stubUploadTransport) ReachHint() string { return "stub" }

func TestProbeReleaseReachableUsesScopedStoreAndPropagatesCancel(t *testing.T) {
	t.Run("scoped_store_release_url", func(t *testing.T) {
		relEnv := brand.Env("RELEASES_URL")
		st := NewStore(Roots{
			ConfigDir: t.TempDir(),
			StateDir:  t.TempDir(),
			CacheDir:  t.TempDir(),
			LookupEnv: func(k string) (string, bool) {
				if k == relEnv {
					return "https://scoped-mirror.example/releases", true
				}
				return "", false
			},
		})
		var gotURL string
		conn := dialStubBridgeConn(t, "probebox", []string{"sandbox"}, func(req proto.Request) (any, *proto.Error) {
			if req.Op == api.OpSandboxProbe {
				var args api.SandboxProbeArgs
				_ = json.Unmarshal(req.Args, &args)
				gotURL = args.ReleaseURL
				tr := true
				return api.CapProbe{ReleaseReachable: &tr}, nil
			}
			return nil, &proto.Error{Code: "bad_request", Message: "unexpected op"}
		})
		ctx := WithStore(context.Background(), st)
		ok, err := probeReleaseReachableForHost(ctx, conn, nil, "")
		if err != nil || !ok {
			t.Fatalf("probeReleaseReachableForHost = (%v, %v), want (true, nil)", ok, err)
		}
		if gotURL != "https://scoped-mirror.example/releases" {
			t.Fatalf("probe release_url = %q, want scoped Store URL", gotURL)
		}
	})

	t.Run("cancelled_probe_aborts_before_fallback_notice", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		conn := dialStubBridgeConn(t, "probebox", []string{"sandbox"}, func(req proto.Request) (any, *proto.Error) {
			cancel()
			return nil, &proto.Error{Code: "failed", Message: "cancelled"}
		})
		var out bytes.Buffer
		_, err := pickRuntimeDeliveryMode(ctx, conn, api.ImagesFetchAuto, EnsureRuntimeOptions{Out: &out}, "https://mirror.example/file")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("pickRuntimeDeliveryMode err = %v, want context.Canceled", err)
		}
		if out.Len() != 0 {
			t.Fatalf("cancelled probe printed fallback notice: %q", out.String())
		}
	})
}

func TestEnsureLaptopCachedRuntimeExtractCancelAndSingleTryHint(t *testing.T) {
	oldAllow := allowInsecureClientRuntimeURL
	allowInsecureClientRuntimeURL = true
	t.Cleanup(func() { allowInsecureClientRuntimeURL = oldAllow })

	var tarBuf bytes.Buffer
	gz := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gz)
	body := []byte("not-the-expected-member")
	if err := tw.WriteHeader(&tar.Header{Name: "other-file", Mode: 0o644, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	archiveBytes := tarBuf.Bytes()
	archiveSHA := runtimeTestSHA(archiveBytes)
	memberSHA := runtimeTestSHA([]byte("expected-member"))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(archiveBytes)
	}))
	defer srv.Close()

	item := api.RuntimeAsset{
		Kind:          supply.KindVMM,
		Name:          "cloud-hypervisor",
		Arch:          "amd64",
		URL:           srv.URL + "/ch.tar.gz",
		SHA256:        memberSHA,
		Size:          int64(len("expected-member")),
		ArchiveFormat: "tar.gz",
		ArchiveMember: "cloud-hypervisor",
		ArchiveSHA256: archiveSHA,
		ArchiveSize:   int64(len(archiveBytes)),
	}

	// Non-cancel extraction failure must strip nested ". Try:" from UserError.Msg.
	_, err := ensureLaptopCachedRuntimeFile(context.Background(), srv.Client(), t.TempDir(), item)
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "digest_mismatch" {
		t.Fatalf("missing member err = %v, want digest_mismatch UserError", err)
	}
	if strings.Contains(ue.Msg, "Try:") {
		t.Fatalf("UserError.Msg contains nested Try: hint: %q", ue.Msg)
	}

	// Cancellation during extraction must return KindCancelled / context.Canceled.
	ctx, cancel := context.WithCancel(context.Background())
	srvCancel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(archiveBytes)
		cancel()
	}))
	defer srvCancel.Close()
	itemCancel := item
	itemCancel.URL = srvCancel.URL + "/ch.tar.gz"
	_, err = ensureLaptopCachedRuntimeFile(ctx, srvCancel.Client(), t.TempDir(), itemCancel)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled extract err = %v, want context.Canceled", err)
	}
}

func TestUpgradeRuntimeArchAndDrainingCancellation(t *testing.T) {
	payload := []byte("fake-vmm")
	sha := runtimeTestSHA(payload)
	manifest := api.RuntimeManifest{
		Release: "0.2.0",
		Runtime: "2026.12.04",
		Items: []api.RuntimeAsset{
			{Kind: supply.KindVMM, Name: "ch-amd64", Arch: "amd64", URL: "https://example.invalid/a", SHA256: sha, Size: int64(len(payload))},
			{Kind: supply.KindVMM, Name: "ch-arm64", Arch: "arm64", URL: "https://example.invalid/b", SHA256: sha, Size: int64(len(payload))},
		},
	}

	t.Run("doctor_error_propagated", func(t *testing.T) {
		var statusCalled atomic.Bool
		conn := dialStubBridgeConn(t, "archbox", []string{"runtime"}, func(req proto.Request) (any, *proto.Error) {
			switch req.Op {
			case api.OpDoctor:
				return nil, &proto.Error{Code: "doctor_failed", Message: "doctor boom"}
			case api.OpRuntimeStatus:
				statusCalled.Store(true)
				return api.RuntimeStatusResult{}, nil
			default:
				return nil, &proto.Error{Code: "bad_request", Message: "unexpected"}
			}
		})
		_, err := UpgradeRuntimeOnUse(context.Background(), conn, UpgradeRuntimeOptions{
			Host:      Host{Name: "archbox"},
			WallLevel: api.LevelMicroVM,
			Manifest:  manifest,
		})
		if err == nil || !strings.Contains(err.Error(), "doctor boom") {
			t.Fatalf("UpgradeRuntimeOnUse(doctor err) = %v, want doctor boom", err)
		}
		if statusCalled.Load() {
			t.Fatal("RuntimeStatus called after Doctor failure")
		}
	})

	t.Run("empty_doctor_arch_does_not_match_all_arches", func(t *testing.T) {
		var statusCalled atomic.Bool
		conn := dialStubBridgeConn(t, "archbox", []string{"runtime"}, func(req proto.Request) (any, *proto.Error) {
			switch req.Op {
			case api.OpDoctor:
				return HostInfo{Arch: ""}, nil
			case api.OpRuntimeStatus:
				statusCalled.Store(true)
				return api.RuntimeStatusResult{}, nil
			default:
				return nil, &proto.Error{Code: "bad_request", Message: "unexpected"}
			}
		})
		res, err := UpgradeRuntimeOnUse(context.Background(), conn, UpgradeRuntimeOptions{
			Host:      Host{Name: "archbox"},
			WallLevel: api.LevelMicroVM,
			Manifest:  manifest,
		})
		if err != nil || res.Checked || statusCalled.Load() {
			t.Fatalf("empty doctor arch = (%+v, %v, statusCalled=%v), want no-op", res, err, statusCalled.Load())
		}
	})

	t.Run("draining_check_propagates_caller_cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		conn := dialStubBridgeConn(t, "sharedbox", []string{"runtime", api.FeatureFacts}, func(req proto.Request) (any, *proto.Error) {
			switch req.Op {
			case api.OpRuntimeStatus:
				return api.RuntimeStatusResult{Files: map[string]int64{}}, nil
			case api.OpHostFacts:
				cancel()
				return nil, &proto.Error{Code: "failed", Message: "facts cancelled"}
			default:
				return nil, &proto.Error{Code: "bad_request", Message: "unexpected"}
			}
		})
		_, err := UpgradeRuntimeOnUse(ctx, conn, UpgradeRuntimeOptions{
			Host:      Host{Name: "sharedbox", Machine: &Machine{Provider: "e2b", ID: "sbx-1"}, Prepared: &HostPrepared{Arch: "amd64"}},
			WallLevel: api.LevelMicroVM,
			Manifest:  manifest,
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("UpgradeRuntimeOnUse(cancelled facts) = %v, want context.Canceled (not needs_answer)", err)
		}
	})
}
