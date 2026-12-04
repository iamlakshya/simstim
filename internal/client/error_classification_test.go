package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
)

type stubRunTransport struct {
	runFn func(ctx context.Context, remote string, stdin io.Reader) ([]byte, error)
}

func (s stubRunTransport) Start(context.Context, string) (Proc, error) {
	return nil, errors.New("unused")
}

func (s stubRunTransport) Run(ctx context.Context, remote string, stdin io.Reader) ([]byte, error) {
	return s.runFn(ctx, remote, stdin)
}

func (s stubRunTransport) ReachHint() string { return "ssh box" }

func TestUploadIncomingArtefactPreservesRefusalsAndCancellation(t *testing.T) {
	t.Parallel()

	refusal := &UserError{
		Msg:  "the host key of box has changed",
		Hint: "Run host rekey.",
		Code: "host_key_changed",
		Kind: KindRefused,
	}
	err := uploadIncomingArtefact(context.Background(), stubRunTransport{
		runFn: func(context.Context, string, io.Reader) ([]byte, error) { return nil, refusal },
	}, "part", strings.NewReader("x"), "DONE", "runtime_fetch_failed", "runtime")
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "host_key_changed" || ue.Kind != KindRefused {
		t.Fatalf("uploadIncomingArtefact(refusal) = %#v, want host_key_changed/KindRefused", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = uploadIncomingArtefact(ctx, stubRunTransport{
		runFn: func(context.Context, string, io.Reader) ([]byte, error) { return nil, errors.New("ssh killed") },
	}, "part", strings.NewReader("x"), "DONE", "runtime_fetch_failed", "runtime")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("uploadIncomingArtefact(canceled) = %v, want context.Canceled", err)
	}
	if !errors.As(err, &ue) || ue.Kind != KindCancelled {
		t.Fatalf("uploadIncomingArtefact(canceled) kind = %#v, want KindCancelled", ue)
	}
}

func TestDownloadLaptopRuntimeURLPreservesCancellation(t *testing.T) {
	t.Parallel()

	wantSum := sha256.Sum256([]byte("abcdef"))
	wantHex := hex.EncodeToString(wantSum[:])

	// 1. Cancelled before hc.Do completes.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := downloadLaptopRuntimeURL(ctx, http.DefaultClient, t.TempDir(), "vmlinux", "http://127.0.0.1:1/file", wantHex, 6)
	var ue *UserError
	if !errors.Is(err, context.Canceled) || !errors.As(err, &ue) || ue.Kind != KindCancelled {
		t.Fatalf("cancelled hc.Do err = %#v, want KindCancelled wrapping context.Canceled", err)
	}

	// 2. Cancelled mid-stream during io.Copy.
	bodyStarted := make(chan struct{})
	releaseSrv := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ab"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		close(bodyStarted)
		select {
		case <-r.Context().Done():
		case <-releaseSrv:
		}
	}))
	defer func() {
		close(releaseSrv)
		srv.Close()
	}()

	cctx, ccancel := context.WithCancel(context.Background())
	go func() {
		<-bodyStarted
		ccancel()
	}()
	_, err = downloadLaptopRuntimeURL(cctx, srv.Client(), t.TempDir(), "vmlinux", srv.URL+"/file", wantHex, 6)
	if !errors.Is(err, context.Canceled) || !errors.As(err, &ue) || ue.Kind != KindCancelled {
		t.Fatalf("cancelled io.Copy err = %#v, want KindCancelled wrapping context.Canceled", err)
	}
}

func TestUpgradeSeedAndTokenLoginPreserveCancellationAndParentDeadline(t *testing.T) {
	t.Parallel()

	// Upgrade: cancelled context during checksums download and latest release check.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := DownloadAndVerifyRelease(ctx, UpgradeOptions{DownloadBase: "http://127.0.0.1:1"}, UpgradePlan{
		TargetTag:   "v1.0.0",
		BaseURL:     "http://127.0.0.1:1",
		ArchiveName: "test.tar.gz",
	})
	var ue *UserError
	if !errors.Is(err, context.Canceled) || !errors.As(err, &ue) || ue.Kind != KindCancelled {
		t.Fatalf("DownloadAndVerifyRelease(canceled) = %#v, want KindCancelled", err)
	}
	_, err = fetchLatestReleaseTag(ctx, UpgradeOptions{APIBaseURL: "http://127.0.0.1:1"}, "owner/repo")
	if !errors.Is(err, context.Canceled) || !errors.As(err, &ue) || ue.Kind != KindCancelled {
		t.Fatalf("fetchLatestReleaseTag(canceled) = %#v, want KindCancelled", err)
	}

	// Seed: cancelled context during prepareOneSeed must not misreport not_a_repo.
	_, err = prepareOneSeed(ctx, t.TempDir(), 0, t.TempDir(), false, 1<<20, nil, map[string]string{})
	if !errors.Is(err, context.Canceled) || !errors.As(err, &ue) || ue.Kind != KindCancelled {
		t.Fatalf("prepareOneSeed(canceled) = %#v, want KindCancelled", err)
	}

	// TokenLogin: parent deadline shorter than TokenLoginTimeout returns timeout StoppedError, not "10m0s".
	if runtime.GOOS != "windows" {
		pctx, pcancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer pcancel()
		var out bytes.Buffer
		_, err = RunTokenLogin(pctx, []string{"sh", "-c", "sleep 5"}, "tok_", nil, &out)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("RunTokenLogin(parent deadline) = %v, want context.DeadlineExceeded", err)
		}
		if !errors.As(err, &ue) || ue.Code != "timeout" || strings.Contains(ue.Msg, "10m0s") {
			t.Fatalf("RunTokenLogin(parent deadline) ue = %#v, want code=timeout without 10m0s", ue)
		}
	}
}

func TestWithMergedPolicyLayerSettingsTranslatesGrantErrors(t *testing.T) {
	t.Parallel()

	args := NewArgs{
		Agent: "shell",
		Wall:  api.LevelProcess,
		Layers: []api.Layer{
			{
				Kind: api.LayerAll,
				Lock: &api.Lock{Sandbox: &api.LayerSandbox{Paste: "text-only"}},
			},
			{
				Kind:    api.LayerRepo,
				Name:    "app",
				Sandbox: &api.LayerSandbox{Paste: "images-and-pdf"},
			},
		},
	}
	_, err := withMergedPolicyLayerSettings(args)
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "policy_locked" || ue.Kind != KindRefused {
		t.Fatalf("withMergedPolicyLayerSettings(locked) = %#v, want policy_locked/KindRefused", err)
	}
}

func TestHintsQuotingAndDowngradeForNoneValidation(t *testing.T) {
	t.Parallel()

	// wallFloorRefused quotes host names and avoids prose fragments.
	ue := wallFloorRefused("my box", false, api.WallNone, api.WallNone, api.WallNone)
	if !strings.Contains(ue.Hint, "'my box'") || strings.Contains(ue.Hint, "use another host") {
		t.Fatalf("wallFloorRefused hint = %q", ue.Hint)
	}

	// checkDrainingBeforeUpgrade emits a clean runnable command hint.
	conn := dialStubBridgeConn(t, "my box", []string{api.FeatureFacts}, func(req proto.Request) (any, *proto.Error) {
		if req.Op == api.OpHostFacts {
			return api.HostFacts{Draining: "maintenance"}, nil
		}
		return nil, &proto.Error{Code: "bad_request", Message: "unexpected"}
	})
	err := checkDrainingBeforeUpgrade(context.Background(), conn, "my box")
	if !errors.As(err, &ue) || ue.Code != "draining" || strings.Contains(ue.Hint, "pick another host") || !strings.Contains(ue.Hint, "'my box'") {
		t.Fatalf("checkDrainingBeforeUpgrade err = %#v", err)
	}

	// Conn.StopWith on old helper reuses helperOldError ("host upgrade ...").
	oldConn := dialStubBridgeConn(t, "my box", nil, func(proto.Request) (any, *proto.Error) {
		return nil, nil
	})
	_, err = oldConn.StopWith(context.Background(), StopArgs{ID: "abcd2345"})
	if !errors.As(err, &ue) || ue.Code != "helper_old" || !strings.Contains(ue.Hint, "host upgrade 'my box'") {
		t.Fatalf("StopWith old helper err = %#v", err)
	}

	// DowngradeForNoneName rejects invalid probed floor and invalid h.WallFloor.
	if _, _, err := DowngradeForNoneName(Host{Name: "box"}, "bogus"); err == nil {
		t.Fatal("DowngradeForNoneName accepted invalid probed floor")
	}
	if _, _, err := DowngradeForNoneName(Host{Name: "box", WallFloor: "bogus"}, ""); err == nil {
		t.Fatal("DowngradeForNoneName accepted invalid h.WallFloor")
	} else if !errors.As(err, &ue) || ue.Code != "bad_value" || ue.Kind != KindUsage {
		t.Fatalf("DowngradeForNoneName invalid h.WallFloor err = %#v", err)
	}
	if floor, from, err := DowngradeForNoneName(Host{Name: "box"}, ""); err != nil || floor != api.LevelNone || from != "default" {
		t.Fatalf("DowngradeForNoneName(empty) = (%q, %q, %v)", floor, from, err)
	}
}

func TestLocalChecksSurfacesAliasConfigWarning(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	dir := ConfigDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	aliasCfg := "[ui]\nmotion = \"on\"\nMotion = \"off\"\n"
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(aliasCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	checks := LocalChecks()
	for _, c := range checks {
		if c.ID == "config-toml" {
			if c.OK || !strings.Contains(c.Detail, "motion") {
				t.Fatalf("config-toml check = %+v, want not OK with alias warning", c)
			}
			return
		}
	}
	t.Fatalf("LocalChecks missing config-toml entry: %+v", checks)
}
