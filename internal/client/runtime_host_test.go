//go:build !windows

// These tests run the real host side over a local /bin/sh transport, which runs
// on Linux and macOS only.

package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
)

type localHostBridge struct {
	dataDir string
	home    string
}

func (l *localHostBridge) Start(ctx context.Context, _ string) (Proc, error) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error, 1)
	//nolint:contextcheck // host.RunBridge runs in-process over io.Pipe without a request context
	go func() {
		err := host.RunBridge(inR, outW)
		_ = outW.Close()
		done <- err
	}()
	go func() {
		<-ctx.Done()
		_ = inW.Close()
		_ = outR.Close()
	}()
	return &pipeBridgeProc{stdin: inW, stdout: outR, done: done}, nil
}

func (l *localHostBridge) Run(ctx context.Context, remote string, stdin io.Reader) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", remote)
	env := slices.Clone(os.Environ())
	env = append(env, "HOME="+l.home, "XDG_DATA_HOME="+l.dataDir)
	cmd.Env = env
	cmd.Stdin = stdin
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		return out.Bytes(), errors.New(strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

func (l *localHostBridge) ReachHint() string { return "check local test bridge" }

func dialLocalBridge(t *testing.T) (*Conn, *localHostBridge) {
	t.Helper()
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	data := filepath.Join(dir, "data")
	state := filepath.Join(dir, "state")
	cfg := filepath.Join(dir, "config")
	cache := filepath.Join(dir, "cache")
	for _, d := range []string{home, data, state, cfg, cache} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("XDG_DATA_HOME", data)
	t.Setenv("XDG_STATE_HOME", state)
	t.Setenv("XDG_CONFIG_HOME", cfg)
	t.Setenv("XDG_CACHE_HOME", cache)

	tr := &localHostBridge{dataDir: data, home: home}
	h := Host{Name: "box", SSH: "box"}
	c, err := dial(context.Background(), h, route{t: tr})
	if err != nil {
		t.Fatalf("dial local bridge: %v", err)
	}
	t.Cleanup(c.Close)
	return c, tr
}

func TestEnsureRuntimeLaptopModeAndCacheReuse(t *testing.T) {
	conn, tr := dialLocalBridge(t)
	oldAllow := allowInsecureClientRuntimeURL
	allowInsecureClientRuntimeURL = true
	t.Cleanup(func() { allowInsecureClientRuntimeURL = oldAllow })

	var hits atomic.Int32
	vmmBytes := bytes.Repeat([]byte("V"), 4096)
	kernBytes := bytes.Repeat([]byte("K"), 2048)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/vmm":
			_, _ = w.Write(vmmBytes)
		case "/kernel":
			_, _ = w.Write(kernBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	manifest := api.RuntimeManifest{
		Release: "0.9.0",
		Runtime: "2026.11.0",
		Items: []api.RuntimeAsset{
			{Kind: "vmm", Name: "cloud-hypervisor", Arch: "amd64", SHA256: runtimeTestSHA(vmmBytes), Size: int64(len(vmmBytes)), URL: srv.URL + "/vmm"},
			{Kind: "kernel", Name: "guest", Arch: "amd64", SHA256: runtimeTestSHA(kernBytes), Size: int64(len(kernBytes)), URL: srv.URL + "/kernel"},
			{Kind: "kernel", Name: "guest-arm", Arch: "arm64", SHA256: strings.Repeat("a", 64), Size: 100, URL: srv.URL + "/unused"},
		},
	}

	var out bytes.Buffer
	res, err := EnsureRuntime(context.Background(), conn, EnsureRuntimeOptions{
		Mode:       api.ImagesFetchLaptop,
		Manifest:   manifest,
		Arch:       "amd64",
		Transport:  tr,
		HTTPClient: srv.Client(),
		Out:        &out,
	})
	if err != nil {
		t.Fatalf("EnsureRuntime laptop: %v", err)
	}
	if res.Mode != api.ImagesFetchLaptop || len(res.Installed) != 2 || hits.Load() != 2 {
		t.Fatalf("res=%+v hits=%d", res, hits.Load())
	}
	if !strings.Contains(out.String(), "cloud-hypervisor") || !strings.Contains(out.String(), "sha256 ok") {
		t.Errorf("progress output missing expected fields:\n%s", out.String())
	}

	// Verify host store modes and laptop cache presence.
	if fi, err := os.Stat(paths.ArtefactFile(runtimeTestSHA(vmmBytes))); err != nil || fi.Mode().Perm() != 0o555 {
		t.Fatalf("vmm mode = %v, err=%v", fi, err)
	}
	if fi, err := os.Stat(paths.ArtefactFile(runtimeTestSHA(kernBytes))); err != nil || fi.Mode().Perm() != 0o444 {
		t.Fatalf("kernel mode = %v, err=%v", fi, err)
	}
	if _, err := os.Stat(filepath.Join(RuntimeCacheDir(), runtimeTestSHA(vmmBytes))); err != nil {
		t.Fatalf("laptop cache missing vmm: %v", err)
	}

	// Calling again skips everything (already present on host).
	res2, err := EnsureRuntime(context.Background(), conn, EnsureRuntimeOptions{
		Mode:       api.ImagesFetchLaptop,
		Manifest:   manifest,
		Arch:       "amd64",
		Transport:  tr,
		HTTPClient: srv.Client(),
	})
	if err != nil || len(res2.Installed) != 0 || res2.AlreadyPresent != 2 || hits.Load() != 2 {
		t.Fatalf("second run = %+v, err=%v, hits=%d", res2, err, hits.Load())
	}

	// Removing from host store re-uploads from laptop cache without hitting HTTP again.
	if err := os.Remove(paths.ArtefactFile(runtimeTestSHA(vmmBytes))); err != nil {
		t.Fatal(err)
	}
	res3, err := EnsureRuntime(context.Background(), conn, EnsureRuntimeOptions{
		Mode:       api.ImagesFetchLaptop,
		Manifest:   manifest,
		Arch:       "amd64",
		Transport:  tr,
		HTTPClient: srv.Client(),
	})
	if err != nil || len(res3.Installed) != 1 || res3.AlreadyPresent != 1 || hits.Load() != 2 {
		t.Fatalf("cache-backed re-upload = %+v, err=%v, hits=%d", res3, err, hits.Load())
	}
}

func TestEnsureRuntimeAutoFallsBackOnceToLaptopOnHostFailure(t *testing.T) {
	conn, tr := dialLocalBridge(t)
	oldAllow := allowInsecureClientRuntimeURL
	allowInsecureClientRuntimeURL = true
	t.Cleanup(func() { allowInsecureClientRuntimeURL = oldAllow })

	payload := bytes.Repeat([]byte("F"), 1024)
	// Host uses its own HTTPS-only client (so http:// fails on the host!),
	// while laptop uses srv.Client() with allowInsecureClientRuntimeURL=true.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	manifest := api.RuntimeManifest{
		Release: "0.9.0",
		Runtime: "2026.11.0",
		Items: []api.RuntimeAsset{{
			Kind: "kernel", Name: "guest", Arch: "amd64", SHA256: runtimeTestSHA(payload), Size: int64(len(payload)), URL: srv.URL + "/guest",
		}},
	}

	reachable := true
	var out bytes.Buffer
	res, err := EnsureRuntime(context.Background(), conn, EnsureRuntimeOptions{
		Mode:       api.ImagesFetchAuto,
		Manifest:   manifest,
		Arch:       "amd64",
		Probe:      &api.CapProbe{ReleaseReachable: &reachable},
		Transport:  tr,
		HTTPClient: srv.Client(),
		Out:        &out,
	})
	if err != nil {
		t.Fatalf("auto fallback failed: %v", err)
	}
	if !res.FellBack || res.Mode != api.ImagesFetchLaptop || len(res.Installed) != 1 {
		t.Fatalf("expected single fallback to laptop, got %+v", res)
	}
	if !strings.Contains(out.String(), "falling back to laptop copy") || !strings.Contains(out.String(), "sha256 ok") {
		t.Errorf("fallback notice missing:\n%s", out.String())
	}

	// Explicit "host" mode must NOT fall back when host download fails.
	if err := os.Remove(paths.ArtefactFile(runtimeTestSHA(payload))); err != nil {
		t.Fatal(err)
	}
	_, err = EnsureRuntime(context.Background(), conn, EnsureRuntimeOptions{
		Mode:       api.ImagesFetchHost,
		Manifest:   manifest,
		Arch:       "amd64",
		Transport:  tr,
		HTTPClient: srv.Client(),
	})
	if err == nil {
		t.Fatal("explicit host mode unexpectedly succeeded on failing host download")
	}
}

func TestEnsureRuntimeAutoUsesLaptopWhenReleaseUnreachable(t *testing.T) {
	conn, tr := dialLocalBridge(t)
	oldAllow := allowInsecureClientRuntimeURL
	allowInsecureClientRuntimeURL = true
	t.Cleanup(func() { allowInsecureClientRuntimeURL = oldAllow })

	payload := bytes.Repeat([]byte("U"), 1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	unreachable := false
	var out bytes.Buffer
	res, err := EnsureRuntime(context.Background(), conn, EnsureRuntimeOptions{
		Mode: api.ImagesFetchAuto,
		Manifest: api.RuntimeManifest{
			Runtime: "2026.11.0",
			Items: []api.RuntimeAsset{{
				Kind: "tools", Name: "tools", Arch: "amd64", SHA256: runtimeTestSHA(payload), Size: int64(len(payload)), URL: srv.URL + "/tools",
			}},
		},
		Arch:       "amd64",
		Probe:      &api.CapProbe{ReleaseReachable: &unreachable},
		Transport:  tr,
		HTTPClient: srv.Client(),
		Out:        &out,
	})
	if err != nil {
		t.Fatalf("auto unreachable: %v", err)
	}
	if res.Mode != api.ImagesFetchLaptop || res.FellBack || len(res.Installed) != 1 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if !strings.Contains(out.String(), "not reachable") {
		t.Errorf("expected unreachable notice:\n%s", out.String())
	}
}

func TestEnsureRuntimeHostModeViaTLSAndStatusPolling(t *testing.T) {
	conn, tr := dialLocalBridge(t)
	payload := bytes.Repeat([]byte("H"), 16384)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	// Note: host.FetchRuntime uses its own TLS roots, so untrusted httptest TLS
	// server fails with certificate error — verify explicit host mode returns
	// that error cleanly (and real HTTPS is verified on host-a and host package tests).
	_, err := EnsureRuntime(context.Background(), conn, EnsureRuntimeOptions{
		Mode: api.ImagesFetchHost,
		Manifest: api.RuntimeManifest{
			Runtime: "2026.11.0",
			Items: []api.RuntimeAsset{{
				Kind: "kernel", Name: "guest", Arch: "amd64", SHA256: runtimeTestSHA(payload), Size: int64(len(payload)), URL: srv.URL + "/guest",
			}},
		},
		Arch:         "amd64",
		Transport:    tr,
		PollInterval: 50 * time.Millisecond,
	})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "runtime_fetch_failed" {
		t.Fatalf("untrusted TLS host fetch = %v, want runtime_fetch_failed", err)
	}
}
