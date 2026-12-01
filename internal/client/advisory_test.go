package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/version"
)

func dialAdvisoryFakeConn(t *testing.T, probe api.CapProbe, newCalls *atomic.Int32) *Conn {
	t.Helper()
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	done := make(chan error, 1)

	go func() {
		defer close(done)
		defer s2cW.Close()
		br := bufio.NewReader(c2sR)
		if f, err := proto.Read(br); err != nil || f.Type != proto.THello {
			return
		}
		w := proto.NewWriter(s2cW)
		if err := w.WriteJSON(proto.THello, proto.Hello{
			Magic:    proto.Magic,
			Protocol: version.Protocol,
			Version:  version.Version,
			Role:     "bridge",
			Features: []string{"sandbox", "runtime"},
		}); err != nil {
			return
		}
		for {
			f, err := proto.Read(br)
			if err != nil {
				return
			}
			if f.Type != proto.TRequest {
				continue
			}
			var req proto.Request
			if err := json.Unmarshal(f.Payload, &req); err != nil {
				return
			}
			var resp proto.Response
			resp.ID = req.ID
			switch req.Op {
			case "sandbox.probe":
				resp.OK = true
				resp.Result, _ = json.Marshal(probe)
			case "new":
				newCalls.Add(1)
				resp.OK = true
				resp.Result, _ = json.Marshal(Session{ID: "abcd2345", Name: "ok", State: api.StateIdle})
			default:
				resp.Error = &proto.Error{Code: "unknown_op", Message: "unsupported"}
			}
			if err := w.WriteJSON(proto.TResponse, resp); err != nil {
				return
			}
		}
	}()

	t.Cleanup(func() {
		_ = c2sW.Close()
		_ = c2sR.Close()
		_ = s2cR.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := dial(ctx, Host{Name: "box", SSH: "box"}, route{t: &advisoryFakeTransport{stdin: c2sW, stdout: s2cR, done: done}})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

type advisoryFakeTransport struct {
	stdin  io.WriteCloser
	stdout io.ReadCloser
	done   chan error
}

func (f *advisoryFakeTransport) Start(context.Context, string) (Proc, error) {
	return &advisoryFakeProc{stdin: f.stdin, stdout: f.stdout, done: f.done}, nil
}

func (f *advisoryFakeTransport) Run(context.Context, string, io.Reader) ([]byte, error) {
	return nil, errors.New("unused")
}

func (f *advisoryFakeTransport) ReachHint() string { return "" }

type advisoryFakeProc struct {
	stdin  io.WriteCloser
	stdout io.ReadCloser
	done   chan error
}

func (p *advisoryFakeProc) Stdin() io.WriteCloser { return p.stdin }
func (p *advisoryFakeProc) Stdout() io.Reader     { return p.stdout }
func (p *advisoryFakeProc) Stderr() string        { return "" }
func (p *advisoryFakeProc) Wait() error           { return <-p.done }
func (p *advisoryFakeProc) Kill()                 { _ = p.stdin.Close() }

func TestNewSessionRefusesKnownBadRuntimeAssetAndProbedOldVMM(t *testing.T) {
	// Place 2 (spec 20.9): fixture release manifest whose runtime matches its own list.
	restore := OverrideRuntimeManifest(func() api.RuntimeManifest {
		return api.RuntimeManifest{
			Release: "0.6.0",
			Runtime: "2026.11.0",
			Items: []api.RuntimeAsset{{
				Kind:    supply.KindVMM,
				Name:    "cloud-hypervisor",
				Version: "51.1",
				Arch:    "amd64",
				SHA256:  strings.Repeat("a", 64),
				Size:    100,
			}},
			Advisories: []api.RuntimeAdvisory{{
				ID:       "GHSA-f47p-p25q-83rh",
				Kind:     supply.KindVMM,
				Name:     "cloud-hypervisor",
				Before:   "51.2",
				Severity: "high",
			}},
		}
	})
	defer restore()

	var newCalls atomic.Int32
	conn := dialAdvisoryFakeConn(t, api.CapProbe{}, &newCalls)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := conn.NewSession(ctx, NewArgs{Agent: "shell", Wall: api.LevelMicroVM})
	var ue *UserError
	if !errors.As(err, &ue) {
		t.Fatalf("NewSession err = %v, want *UserError", err)
	}
	if ue.Code != "runtime_advisory" || ue.Kind != KindRefused {
		t.Fatalf("ue = %+v, want runtime_advisory / KindRefused", ue)
	}
	if ue.Msg != "cloud-hypervisor 51.1 on box has a known advisory: GHSA-f47p-p25q-83rh" {
		t.Errorf("Msg = %q", ue.Msg)
	}
	if ue.Hint != brand.Name+" host upgrade box" {
		t.Errorf("Hint = %q, want %q", ue.Hint, brand.Name+" host upgrade box")
	}
	if newCalls.Load() != 0 {
		t.Fatalf("new RPC was called %d times, want 0", newCalls.Load())
	}

	// Empty manifest items, but host probes an old Cloud Hypervisor 51.1: refused too.
	restoreEmpty := OverrideRuntimeManifest(func() api.RuntimeManifest { return api.RuntimeManifest{} })
	defer restoreEmpty()

	var newCalls2 atomic.Int32
	oldProbe := api.CapProbe{
		Walls: []api.WallProbe{
			{Level: api.LevelMicroVM, Driver: "chv", OK: true, Version: "51.1", Facts: map[string]string{"kernel": "6.18.62"}},
			{Level: api.LevelGVisor, Driver: "gvisor", OK: true, Version: "release-20261123.1"},
		},
	}
	conn2 := dialAdvisoryFakeConn(t, oldProbe, &newCalls2)
	_, err = conn2.NewSession(ctx, NewArgs{Agent: "shell", Wall: api.LevelMicroVM})
	if !errors.As(err, &ue) || ue.Code != "runtime_advisory" || !strings.Contains(ue.Msg, "GHSA-f47p-p25q-83rh") {
		t.Fatalf("probed old VMM err = %v, want runtime_advisory GHSA-f47p-p25q-83rh", err)
	}
	if newCalls2.Load() != 0 {
		t.Fatalf("new RPC called %d times for old probed VMM, want 0", newCalls2.Load())
	}

	// Process wall on the same host is not blocked by a VMM advisory.
	if _, err := conn2.NewSession(ctx, NewArgs{Agent: "shell", Wall: api.LevelProcess}); err != nil {
		t.Fatalf("process wall should not be blocked by VMM advisory: %v", err)
	}
	if newCalls2.Load() != 1 {
		t.Fatalf("newCalls2 = %d, want 1", newCalls2.Load())
	}
}

func TestCheckProbedWallAdvisoriesKernelFactsAndPaths(t *testing.T) {
	advs := []supply.Advisory{{
		ID:       "GHSA-kern-61863",
		Kind:     supply.KindKernel,
		Name:     "guest",
		Before:   "6.18.63",
		Severity: "high",
	}}
	patchedAdvs := []supply.Advisory{{
		ID:       "GHSA-kern-61862",
		Kind:     supply.KindKernel,
		Name:     "guest",
		Before:   "6.18.62",
		Severity: "high",
	}}

	// H9 sha256 artefact path with kernel_version fact: matches kernel_version,
	// never misreading "256" from /sha256/ or "1" from /srv/u1/.
	h9Probe := []api.WallProbe{{
		Level:   api.LevelMicroVM,
		Driver:  "chv",
		OK:      true,
		Version: "55.0",
		Facts: map[string]string{
			"kernel":         "/srv/u1/.local/share/" + brand.Name + "/artefacts/sha256/011100a36d401b7eff9c4ab132bd570c9a4f9bd7a70550d32b0aaa6cb1455027",
			"kernel_version": "6.18.62",
		},
	}}
	if err := checkProbedWallAdvisories("box", api.LevelMicroVM, h9Probe, advs); err == nil || !strings.Contains(err.Error(), "guest kernel 6.18.62") {
		t.Fatalf("H9 probe with kernel_version 6.18.62 vs <6.18.63 = %v, want guest kernel 6.18.62 advisory", err)
	}
	if err := checkProbedWallAdvisories("box", api.LevelMicroVM, h9Probe, patchedAdvs); err != nil {
		t.Fatalf("H9 probe with kernel_version 6.18.62 vs <6.18.62 = %v, want nil", err)
	}

	// Older helper omitting kernel_version with H9 path /srv/u1/.../sha256/...:
	// must NEVER parse "1" from /u1/ or "256" from /sha256/ as a kernel version.
	h9PathOnly := []api.WallProbe{{
		Level:   api.LevelMicroVM,
		Driver:  "chv",
		OK:      true,
		Version: "55.0",
		Facts: map[string]string{
			"kernel": "/srv/u1/.local/share/" + brand.Name + "/artefacts/sha256/011100a36d401b7eff9c4ab132bd570c9a4f9bd7a70550d32b0aaa6cb1455027",
		},
	}}
	if err := checkProbedWallAdvisories("box", api.LevelMicroVM, h9PathOnly, patchedAdvs); err != nil {
		t.Fatalf("H9 path-only under /srv/u1/ falsely matched advisory: %v", err)
	}

	// Legacy runtime path without kernel_version extracts "6.18.62" from "-k6.18.62/vmlinux".
	legacyProbe := []api.WallProbe{{
		Level:   api.LevelMicroVM,
		Driver:  "firecracker",
		OK:      true,
		Version: "1.18.0",
		Facts: map[string]string{
			"kernel": "/srv/user/.local/share/" + brand.Name + "/artefacts/runtime/chv-v55.0-k6.18.62/vmlinux",
		},
	}}
	if err := checkProbedWallAdvisories("box", api.LevelMicroVM, legacyProbe, advs); err == nil || !strings.Contains(err.Error(), "guest kernel 6.18.62") {
		t.Fatalf("legacy runtime path vs <6.18.63 = %v, want guest kernel 6.18.62 advisory", err)
	}
	if err := checkProbedWallAdvisories("box", api.LevelMicroVM, legacyProbe, patchedAdvs); err != nil {
		t.Fatalf("legacy runtime path vs <6.18.62 = %v, want nil", err)
	}

	// Embedded DefaultRuntimeManifest carries pin dates and default advisories.
	rm := DefaultRuntimeManifest()
	if len(rm.Advisories) == 0 {
		t.Fatal("DefaultRuntimeManifest().Advisories is empty")
	}
	pinChecks := RuntimePinChecksFromManifest(rm, time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC))
	joined := ""
	for _, c := range pinChecks {
		joined += c.Detail + "\n"
	}
	for _, want := range []string{"cloud-hypervisor 55.0:", "firecracker 1.18.0:", "guest 6.18.62:", "runsc 20261123.1:"} {
		if !strings.Contains(joined, want) {
			t.Errorf("RuntimePinChecksFromManifest(DefaultRuntimeManifest()) missing %q:\n%s", want, joined)
		}
	}
}

func TestNewSessionRefusesKnownBadGVisorRuntime(t *testing.T) {
	restore := OverrideRuntimeManifest(func() api.RuntimeManifest {
		return api.RuntimeManifest{
			Release: "0.6.0",
			Runtime: "2026.11.0",
			Items: []api.RuntimeAsset{{
				Kind:    supply.KindGVisor,
				Name:    "runsc",
				Version: "release-20261102.0",
				Arch:    "amd64",
				SHA256:  strings.Repeat("b", 64),
				Size:    100,
			}},
			Advisories: []api.RuntimeAdvisory{{
				ID:       "GHSA-gvisor-old",
				Kind:     supply.KindGVisor,
				Name:     "runsc",
				Before:   "release-20261123.1",
				Severity: "high",
			}},
		}
	})
	defer restore()

	var newCalls atomic.Int32
	conn := dialAdvisoryFakeConn(t, api.CapProbe{}, &newCalls)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := conn.NewSession(ctx, NewArgs{Agent: "shell", Wall: api.LevelGVisor})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "runtime_advisory" || !strings.Contains(ue.Msg, "GHSA-gvisor-old") {
		t.Fatalf("gvisor start err = %v, want runtime_advisory GHSA-gvisor-old", err)
	}
	if newCalls.Load() != 0 {
		t.Fatalf("newCalls = %d, want 0", newCalls.Load())
	}
}

func TestSessionAdvisoriesHealthPinAgesAndXTVersion(t *testing.T) {
	advs := []supply.Advisory{
		{ID: "GHSA-f47p-p25q-83rh", Kind: supply.KindVMM, Name: "cloud-hypervisor", Before: "51.2", Severity: "high"},
		{ID: "GHSA-kern-1", Kind: supply.KindKernel, Name: "guest", Before: "6.18.10", Severity: "high"},
		{ID: "GHSA-gvisor-1", Kind: supply.KindGVisor, Name: "runsc", Before: "release-20261123.1", Severity: "high"},
		{ID: "GHSA-vt-1", Kind: supply.KindTerminal, Name: supply.TerminalLibraryName(), Before: "0.6.1", Severity: "high"},
		{ID: "CVE-2024-56803", Kind: supply.KindLaptopTerminal, Name: "ghostty", Before: "1.0.1", Severity: "high"},
	}

	sVMM := Session{
		ID:          "aaaa1111",
		Name:        "old-vm",
		State:       api.StateWorking,
		HostVersion: "0.6.0-1a2b3c4d",
		Wall:        &api.WallInfo{Level: api.LevelMicroVM, Driver: "chv", Version: "51.1", Runtime: "chv-v51.1-k6.18.9"},
	}
	got := SessionAdvisoriesWith(sVMM, advs)
	if ids := AdvisoryIDs(got); !strings.Contains(ids, "GHSA-f47p-p25q-83rh") || !strings.Contains(ids, "GHSA-kern-1") || !strings.Contains(ids, "GHSA-vt-1") {
		t.Fatalf("SessionAdvisoriesWith(sVMM) = %q, want VMM + kernel + terminal advisories", ids)
	}

	sEnded := sVMM
	sEnded.State = api.StateExited
	if endedMatches := SessionAdvisoriesWith(sEnded, advs); len(endedMatches) != 0 {
		t.Fatalf("ended session must not match advisories, got %+v", endedMatches)
	}

	sGVisor := Session{
		ID:    "bbbb2222",
		Name:  "old-gv",
		State: api.StateIdle,
		Wall:  &api.WallInfo{Level: api.LevelGVisor, Driver: "gvisor", Version: "release-20261102.0"},
	}
	if gv := SessionAdvisoriesWith(sGVisor, advs); len(gv) != 1 || gv[0].ID != "GHSA-gvisor-1" {
		t.Fatalf("SessionAdvisoriesWith(sGVisor) = %+v, want GHSA-gvisor-1", gv)
	}

	// Place 4: AdvisoryHealthCheck warns on running matching sessions.
	hc, ok := AdvisoryHealthCheck([]Session{sVMM, sEnded}, advs)
	if !ok || hc.Name != "advisory" || hc.OK || !strings.Contains(hc.Detail, "old-vm") || !strings.Contains(hc.Detail, "GHSA-f47p-p25q-83rh") {
		t.Fatalf("AdvisoryHealthCheck = (%+v, %v)", hc, ok)
	}
	if _, ok := AdvisoryHealthCheck([]Session{sEnded}, advs); ok {
		t.Fatal("AdvisoryHealthCheck should not warn when only ended sessions match")
	}

	// Place 5: RuntimePinChecksFromManifest formats age and EOL.
	rm := api.RuntimeManifest{
		Release: "0.6.0",
		Runtime: "2026.11.0",
		Items: []api.RuntimeAsset{
			{Kind: supply.KindVMM, Name: "cloud-hypervisor", Version: "54.0", Arch: "amd64", Released: "2026-10-14", EOL: "2027-01-06"},
			{Kind: supply.KindVMM, Name: "cloud-hypervisor", Version: "54.0", Arch: "arm64", Released: "2026-10-14", EOL: "2027-01-06"},
		},
	}
	checks := RuntimePinChecksFromManifest(rm, time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC))
	if len(checks) != 1 || !checks[0].OK || checks[0].Detail != "cloud-hypervisor 54.0: 27 days old, fixes until 2027-01-06" {
		t.Fatalf("RuntimePinChecksFromManifest = %+v", checks)
	}

	// Place 3 (XTVERSION): warns on matching laptop terminal.
	var warn bytes.Buffer
	xt := CheckXTVersionReply("\x1bP>|ghostty 1.0.0\x1b\\", &warn, advs)
	if len(xt) != 1 || xt[0].ID != "CVE-2024-56803" || !strings.Contains(warn.String(), "ghostty 1.0.0") || !strings.Contains(warn.String(), "Try:") {
		t.Fatalf("CheckXTVersionReply = (%+v, %q)", xt, warn.String())
	}
}

func dialAdvisoryErrorConn(t *testing.T, probeErr *proto.Error) *Conn {
	t.Helper()
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	done := make(chan error, 1)
	go func() {
		defer close(done)
		defer s2cW.Close()
		br := bufio.NewReader(c2sR)
		if f, err := proto.Read(br); err != nil || f.Type != proto.THello {
			return
		}
		w := proto.NewWriter(s2cW)
		if err := w.WriteJSON(proto.THello, proto.Hello{
			Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version,
			Role: "bridge", Features: []string{"sandbox"},
		}); err != nil {
			return
		}
		for {
			f, err := proto.Read(br)
			if err != nil {
				return
			}
			if f.Type != proto.TRequest {
				continue
			}
			var req proto.Request
			if err := json.Unmarshal(f.Payload, &req); err != nil {
				return
			}
			resp := proto.Response{ID: req.ID, Error: probeErr}
			if err := w.WriteJSON(proto.TResponse, resp); err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() {
		_ = c2sW.Close()
		_ = c2sR.Close()
		_ = s2cR.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := dial(ctx, Host{Name: "my box", SSH: "box"}, route{t: &advisoryFakeTransport{stdin: c2sW, stdout: s2cR, done: done}})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestCheckStartAdvisoriesSurfacesCapProbeErrors(t *testing.T) {
	restore := OverrideRuntimeManifest(func() api.RuntimeManifest { return api.RuntimeManifest{} })
	defer restore()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Real probe error must fail closed with advisory_probe_failed and Try: hint.
	connFail := dialAdvisoryErrorConn(t, &proto.Error{Code: "probe_failed", Message: "kvm stat failed"})
	err := CheckStartAdvisories(ctx, connFail, NewArgs{Wall: api.LevelMicroVM})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "advisory_probe_failed" || ue.Kind != KindFailed {
		t.Fatalf("CheckStartAdvisories(probe_failed) = %v, want advisory_probe_failed", err)
	}
	if !strings.Contains(ue.Hint, "host doctor 'my box'") {
		t.Fatalf("Hint = %q, want quoted host doctor hint", ue.Hint)
	}

	// Unsupported sandbox.probe (unknown_op) degrades explicitly instead of breaking old helpers.
	connOld := dialAdvisoryErrorConn(t, &proto.Error{Code: "unknown_op", Message: "unknown request sandbox.probe"})
	if err := CheckStartAdvisories(ctx, connOld, NewArgs{Wall: api.LevelMicroVM}); err != nil {
		t.Fatalf("CheckStartAdvisories(unknown_op) = %v, want nil", err)
	}
}
