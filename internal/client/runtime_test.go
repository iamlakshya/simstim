package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

func runtimeTestSHA(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

type pipeBridgeProc struct {
	stdin  io.WriteCloser
	stdout io.Reader
	done   chan error
}

func (p *pipeBridgeProc) Stdin() io.WriteCloser { return p.stdin }
func (p *pipeBridgeProc) Stdout() io.Reader     { return p.stdout }
func (p *pipeBridgeProc) Stderr() string        { return "" }
func (p *pipeBridgeProc) Kill()                 { _ = p.stdin.Close() }
func (p *pipeBridgeProc) Wait() error           { return <-p.done }

func TestEnsureLaptopCacheRejectsBadDigestAndOversize(t *testing.T) {
	oldAllow := allowInsecureClientRuntimeURL
	allowInsecureClientRuntimeURL = true
	t.Cleanup(func() { allowInsecureClientRuntimeURL = oldAllow })

	want := bytes.Repeat([]byte("X"), 512)
	wantHex := runtimeTestSHA(want)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bad":
			_, _ = w.Write(bytes.Repeat([]byte("Y"), 512))
		case "/big":
			fl, _ := w.(http.Flusher)
			_, _ = w.Write(bytes.Repeat([]byte("Z"), 256))
			if fl != nil {
				fl.Flush()
			}
			_, _ = w.Write(bytes.Repeat([]byte("Z"), 400))
		}
	}))
	defer srv.Close()

	cacheDir := t.TempDir()
	_, err := ensureLaptopCachedRuntimeFile(context.Background(), srv.Client(), cacheDir, api.RuntimeAsset{
		Kind: "kernel", Name: "guest", SHA256: wantHex, Size: int64(len(want)), URL: srv.URL + "/bad",
	})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "digest_mismatch" {
		t.Fatalf("bad digest = %v, want digest_mismatch", err)
	}
	_, err = ensureLaptopCachedRuntimeFile(context.Background(), srv.Client(), cacheDir, api.RuntimeAsset{
		Kind: "kernel", Name: "guest", SHA256: wantHex, Size: int64(len(want)), URL: srv.URL + "/big",
	})
	if !errors.As(err, &ue) || ue.Code != "runtime_too_big" {
		t.Fatalf("oversize = %v, want runtime_too_big", err)
	}
	if entries, err := os.ReadDir(cacheDir); err != nil || len(entries) != 0 {
		t.Fatalf("cacheDir not clean after rejected downloads: %+v, err=%v", entries, err)
	}
}

func TestEnsureRuntimeHostModeSuccessAndStatusPolling(t *testing.T) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error, 1)

	var polled atomic.Int32
	fetchStarted := make(chan struct{})
	pollSeen := make(chan struct{})
	var closePollSeen atomic.Bool

	payload := bytes.Repeat([]byte("M"), 32768)
	wantHex := runtimeTestSHA(payload)

	go func() {
		defer func() {
			_ = outW.Close()
			done <- nil
		}()
		r := bufio.NewReader(inR)
		w := proto.NewWriter(outW)
		if _, err := proto.Read(r); err != nil {
			return
		}
		_ = w.WriteJSON(proto.THello, proto.Hello{
			Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version,
			Role: "bridge", Features: []string{"sandbox", "runtime"},
		})
		for {
			f, err := proto.Read(r)
			if err != nil {
				return
			}
			if f.Type != proto.TRequest {
				continue
			}
			var req proto.Request
			if json.Unmarshal(f.Payload, &req) != nil {
				continue
			}
			go func(req proto.Request) {
				switch req.Op {
				case "runtime.status":
					st := api.RuntimeStatusResult{Files: map[string]int64{}}
					select {
					case <-fetchStarted:
						// The client polls again only after it has handled,
						// and printed, the reply before, so the fetch may
						// answer once a second poll arrives. Answering at
						// the first would race its reply.
						n := polled.Add(1)
						st.Active = []api.RuntimeTransfer{{
							SHA256: wantHex, Name: "cloud-hypervisor", Bytes: int64(len(payload) / 2), Size: int64(len(payload)),
						}}
						if n >= 2 && closePollSeen.CompareAndSwap(false, true) {
							close(pollSeen)
						}
					default:
					}
					raw, _ := json.Marshal(st)
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: raw})
				case "runtime.fetch":
					close(fetchStarted)
					select {
					case <-pollSeen:
					case <-time.After(2 * time.Second):
					}
					res := api.RuntimeInstallResult{
						Runtime: "2026.11.0",
						Installed: []api.RuntimeInstalledFile{{
							Kind: "vmm", Name: "cloud-hypervisor", SHA256: wantHex,
							Size: int64(len(payload)), DurationMS: 42,
						}},
					}
					raw, _ := json.Marshal(res)
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: raw})
				}
			}(req)
		}
	}()

	tr := &fixedProcTransport{proc: &pipeBridgeProc{stdin: inW, stdout: outR, done: done}}
	conn, err := dial(context.Background(), Host{Name: "cloud", SSH: "cloud"}, route{t: tr})
	if err != nil {
		t.Fatalf("dial fake runtime bridge: %v", err)
	}
	defer conn.Close()

	reachable := true
	var out bytes.Buffer
	res, err := EnsureRuntime(context.Background(), conn, EnsureRuntimeOptions{
		Mode: api.ImagesFetchAuto,
		Manifest: api.RuntimeManifest{
			Release: "0.9.0",
			Runtime: "2026.11.0",
			Items: []api.RuntimeAsset{{
				Kind: "vmm", Name: "cloud-hypervisor", Arch: "amd64",
				SHA256: wantHex, Size: int64(len(payload)), URL: "https://example.invalid/vmm",
			}},
		},
		Arch:         "amd64",
		Probe:        &api.CapProbe{ReleaseReachable: &reachable},
		PollInterval: 20 * time.Millisecond,
		Out:          &out,
	})
	if err != nil {
		t.Fatalf("EnsureRuntime auto->host: %v", err)
	}
	if res.Mode != api.ImagesFetchHost || res.FellBack || len(res.Installed) != 1 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if polled.Load() < 2 {
		t.Errorf("expected at least 2 runtime.status polls during runtime.fetch, got %d", polled.Load())
	}
	if !strings.Contains(out.String(), "fetching cloud-hypervisor") || !strings.Contains(out.String(), "sha256 ok") {
		t.Errorf("expected polling and completion lines:\n%s", out.String())
	}
}

type fixedProcTransport struct {
	proc Proc
}

func (f *fixedProcTransport) Start(context.Context, string) (Proc, error) { return f.proc, nil }
func (f *fixedProcTransport) Run(context.Context, string, io.Reader) ([]byte, error) {
	return nil, errors.New("not used")
}
func (f *fixedProcTransport) ReachHint() string { return "fake" }

func TestDefaultSettingsImagesFetch(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	s, warn := LoadSettingsChecked()
	if warn != "" {
		t.Fatalf("LoadSettingsChecked warn = %q", warn)
	}
	if s.Images.Fetch != api.ImagesFetchAuto {
		t.Fatalf("default images.fetch = %q, want %q", s.Images.Fetch, api.ImagesFetchAuto)
	}
	if err := os.MkdirAll(ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(SettingsPath(), []byte("[images]\nfetch = \"laptop\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, warn = LoadSettingsChecked()
	if warn != "" || s.Images.Fetch != api.ImagesFetchLaptop {
		t.Fatalf("loaded images.fetch = (%q, %q), want (laptop, empty)", s.Images.Fetch, warn)
	}
}

func TestEnsureRuntimeInvalidModeSingleHint(t *testing.T) {
	_, err := EnsureRuntime(context.Background(), nil, EnsureRuntimeOptions{Mode: "peer"})
	var ue *UserError
	if !errors.As(err, &ue) {
		t.Fatalf("EnsureRuntime invalid mode = %v, want *UserError", err)
	}
	if ue.Code != "bad_value" || ue.Kind != KindUsage {
		t.Fatalf("unexpected error metadata: %+v", ue)
	}
	if strings.Contains(ue.Msg, "Try:") {
		t.Fatalf("UserError.Msg must not embed a second Try: hint, got %q", ue.Msg)
	}
	if ue.Hint == "" {
		t.Fatal("UserError.Hint is empty")
	}
}
