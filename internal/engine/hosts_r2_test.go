package engine

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/provider"
)

type failingDestroyProvider struct {
	name       string
	destroyErr error
	destroyed  int
}

func (p *failingDestroyProvider) Name() string { return p.name }
func (p *failingDestroyProvider) Create(context.Context, provider.Request) (client.Host, error) {
	return client.Host{}, nil
}
func (p *failingDestroyProvider) Open(client.Host) (client.Lifecycle, error) {
	return &failingDestroyLifecycle{p: p}, nil
}

type failingDestroyLifecycle struct{ p *failingDestroyProvider }

func (*failingDestroyLifecycle) Status(context.Context) (string, error) {
	return client.MachineRunning, nil
}
func (*failingDestroyLifecycle) Start(context.Context) error { return nil }
func (*failingDestroyLifecycle) Stop(context.Context) error  { return nil }
func (l *failingDestroyLifecycle) Destroy(context.Context) error {
	l.p.destroyed++
	return l.p.destroyErr
}
func (*failingDestroyLifecycle) Transport(context.Context, bool) (client.Transport, error) {
	return nil, nil
}

func TestHostLookupErrorsDoNotDeletePinOrBypassAddLockCheck(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	eng, st := newIsolatedEngine(t)

	// Write a valid pin and a corrupt hosts.toml.
	pinPath, err := st.PinPath("box")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(pinPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pinPath, []byte("box ssh-ed25519 AAAA\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(st.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(st.HostsPath(), []byte("[[host\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// RemoveUnsavedPin must keep the pin when hosts.toml is unreadable/corrupt.
	eng.RemoveUnsavedPin(ctx, "box")
	if !st.HasPin("box") {
		t.Fatal("RemoveUnsavedPin deleted a pin when hosts.toml failed to parse")
	}

	// acquireAddHostLock must fail fast on corrupt hosts.toml instead of returning prevHost == nil.
	if _, _, err := eng.acquireAddHostLock(ctx, "box", false); err == nil {
		t.Fatal("acquireAddHostLock succeeded on corrupt hosts.toml, want error")
	}
}

func TestFinishPurgeAndDestroyAndForgetPreservePartialResultOnForgetError(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. destroyAndForget preserves Destroyed/Purged/RotateSecrets when ForgetHost fails.
	prov := &failingDestroyProvider{name: "fake"}
	eng, _ := newIsolatedEngine(t, prov)
	h := client.Host{
		Name:    "box",
		Secrets: []string{"API_KEY"},
		Machine: &client.Machine{Provider: "fake", ID: "m-1"},
	}
	lc, err := prov.Open(h)
	if err != nil {
		t.Fatal(err)
	}
	base := RemoveHostResult{
		Host:            "box",
		Purged:          true,
		Removed:         []string{"~/.local/share/tool"},
		RemovedSessions: []string{"s1"},
	}
	res, err := eng.destroyAndForget(ctx, h, lc, nil, base, NopObserver{})
	if err == nil {
		t.Fatal("expected ForgetHost error when host is absent from hosts.toml")
	}
	if prov.destroyed != 1 {
		t.Fatalf("destroyed = %d, want 1", prov.destroyed)
	}
	if !res.Destroyed || !res.Purged || res.Forgot || !slices.Equal(res.RotateSecrets, []string{"API_KEY"}) || !slices.Equal(res.RemovedSessions, []string{"s1"}) {
		t.Fatalf("destroyAndForget dropped partial result: %+v", res)
	}

	// 2. finishPurge preserves Purged/Removed/RotateSecrets when ForgetHostIfUnchanged fails.
	res2, err := eng.finishPurge(ctx, h, RemoveHostRequest{Host: "box", Purge: true}, nil, []string{"API_KEY"}, base, NopObserver{})
	if err == nil {
		t.Fatal("expected ForgetHostIfUnchanged error when host is absent from hosts.toml")
	}
	if !res2.Purged || res2.Forgot || !slices.Equal(res2.RotateSecrets, []string{"API_KEY"}) || len(res2.Removed) != 1 {
		t.Fatalf("finishPurge dropped partial result: %+v", res2)
	}
}

func TestRotateSecretsWarnsOnUnreadableConfig(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	eng, st := newIsolatedEngine(t)

	if err := os.MkdirAll(st.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(st.SettingsPath(), []byte("[secrets\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := client.Host{Name: "box", SSH: "box"}
	if err := st.SaveHost(ctx, h); err != nil {
		t.Fatal(err)
	}

	var warns []string
	obs := FuncObserver{OnStep: func(s Step) {
		if s.State == StepWarn {
			warns = append(warns, s.ID)
		}
	}}
	res, err := eng.ForgetHost(ctx, ForgetHostRequest{Host: "box"}, obs)
	if err != nil {
		t.Fatalf("ForgetHost: %v", err)
	}
	if !slices.Contains(warns, "host.rm.rotate_secrets.warning") {
		t.Fatalf("expected host.rm.rotate_secrets.warning step, got %v", warns)
	}
	if len(res.Warnings) == 0 || !strings.Contains(res.Warnings[0], "secret rotation list may be incomplete") {
		t.Fatalf("expected rotateSecrets warning on RemoveHostResult, got %+v", res.Warnings)
	}

	// Verify removePurge / runHostPurgeStep preserves rotateWarn (with empty and
	// non-empty host purge warnings) and --purge --destroy emits the step once.
	for _, tc := range []struct {
		name        string
		purgeWarns  []string
		destroy     bool
		wantStepCnt int
	}{
		{name: "purge_empty_host_warnings", purgeWarns: nil, destroy: false, wantStepCnt: 1},
		{name: "purge_and_destroy_with_host_warnings", purgeWarns: []string{"leftover helper note"}, destroy: true, wantStepCnt: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &clienttest.Transport{
				Features: []string{api.FeaturePurge},
				Answers: map[string]any{
					api.OpHostPurge: api.PurgeResult{
						Removed:  []string{"~/.local/share/" + brand.Name},
						Warnings: slices.Clone(tc.purgeWarns),
					},
				},
			}
			m := clienttest.NewMachine(client.MachineRunning, tr)
			pEng, pSt := newIsolatedEngine(t, fakeEngineProvider{name: "fake", lc: m})
			if err := os.MkdirAll(pSt.ConfigDir(), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(pSt.SettingsPath(), []byte("[secrets\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			mh := client.Host{
				Name:    "box",
				Trusted: true,
				Machine: &client.Machine{Provider: "fake", ID: "fake-box"},
			}
			if err := pSt.SaveHost(ctx, mh); err != nil {
				t.Fatal(err)
			}
			var rotateSteps int
			pObs := FuncObserver{OnStep: func(s Step) {
				if s.ID == "host.rm.rotate_secrets.warning" {
					rotateSteps++
				}
			}}
			pRes, err := pEng.RemoveHost(ctx, RemoveHostRequest{
				Host:    "box",
				Purge:   true,
				Destroy: tc.destroy,
				Confirm: "box",
			}, pObs)
			if err != nil {
				t.Fatalf("RemoveHost: %v", err)
			}
			if rotateSteps != tc.wantStepCnt {
				t.Fatalf("host.rm.rotate_secrets.warning steps = %d, want %d", rotateSteps, tc.wantStepCnt)
			}
			var gotRotateWarn int
			for _, w := range pRes.Warnings {
				if strings.Contains(w, "secret rotation list may be incomplete") {
					gotRotateWarn++
				}
			}
			if gotRotateWarn != 1 {
				t.Fatalf("rotate warnings in RemoveHostResult.Warnings = %d (warnings=%+v), want 1", gotRotateWarn, pRes.Warnings)
			}
			for _, wantW := range tc.purgeWarns {
				if !slices.Contains(pRes.Warnings, wantW) {
					t.Fatalf("expected host purge warning %q in %+v", wantW, pRes.Warnings)
				}
			}
		})
	}

	// Incomplete host purge must stop before root undo, destroy or forgetting
	// the host, leave PurgeHostDone=false, and substitute <host> in the retry hint.
	t.Run("purge_incomplete_preserves_host_and_skips_root_undo", func(t *testing.T) {
		tr := &clienttest.Transport{
			Features: []string{api.FeaturePurge},
		}
		tr.Fail(api.OpHostPurge, &proto.Error{
			Code:    "purge_incomplete",
			Message: "could not remove every session on this host; kept: lock2345 (busy)",
			Hint:    "Wait for busy session operations to finish, then run `" + brand.Name + " host rm <host> --purge` again.",
		})
		m := clienttest.NewMachine(client.MachineRunning, tr)
		pEng, pSt := newIsolatedEngine(t, fakeEngineProvider{name: "fake", lc: m})
		mh := client.Host{
			Name:    "box",
			Trusted: true,
			Machine: &client.Machine{Provider: "fake", ID: "fake-box"},
		}
		if err := pSt.SaveHost(ctx, mh); err != nil {
			t.Fatal(err)
		}
		_, err := pEng.RemoveHost(ctx, RemoveHostRequest{
			Host:    "box",
			Purge:   true,
			Force:   true,
			Destroy: true,
			Confirm: "box",
		}, NopObserver{})
		var engErr *Error
		if !errors.As(err, &engErr) || engErr.Code != "purge_incomplete" {
			t.Fatalf("RemoveHost(purge_incomplete) = %v, want purge_incomplete", err)
		}
		if !strings.Contains(engErr.Try.Text, "host rm box --purge") {
			t.Fatalf("purge_incomplete Try hint = %q, want substituted host name 'box'", engErr.Try.Text)
		}
		if rec, ok, rerr := pSt.LoadRemovalRecord("box"); rerr != nil || (ok && rec.PurgeHostDone) {
			t.Fatalf("removal record = (%+v, ok=%v, err=%v), want PurgeHostDone=false", rec, ok, rerr)
		}
		if _, ferr := pSt.FindHost("box"); ferr != nil {
			t.Fatalf("host 'box' forgotten despite purge_incomplete: %v", ferr)
		}
		if st, serr := m.Status(ctx); serr != nil || st != client.MachineRunning {
			t.Fatalf("machine state = (%v, %v), want still running (not destroyed)", st, serr)
		}
	})
}

func TestResolveAddWallFloorUsesRuntimeStatusAndReprobeFailureWarns(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. resolveAddWallFloor uses rtStatus so LevelAfterRoot reflects microvm when vmm runtime matches.
	probe := api.CapProbe{
		OS:          "linux",
		Arch:        "amd64",
		Kernel:      "6.12.0",
		Bwrap:       true,
		UserNS:      true,
		LandlockABI: 3,
		Seccomp:     true,
		KVM:         api.KVM{Present: true, Usable: false},
	}
	rtStatus := api.RuntimeStatus{
		Items: []api.RuntimeItem{{Kind: "vmm", Arch: "amd64", HostKernel: ">=6.1"}},
	}
	target, nowLvl, afterRoot, err := resolveAddWallFloor("box", "", probe, rtStatus, client.RootStepPlan{})
	if err != nil {
		t.Fatalf("resolveAddWallFloor: %v", err)
	}
	if target != api.LevelProcess || nowLvl != api.LevelProcess || afterRoot != api.LevelMicroVM {
		t.Fatalf("resolveAddWallFloor = (%q, %q, %q), want (process, process, microvm)", target, nowLvl, afterRoot)
	}
	// Without installed runtimes, resolveAddWallFloor must not claim uninstalled manifest levels.
	targetNoRT, nowNoRT, _, err := resolveAddWallFloor("box", "", probe, api.RuntimeStatus{}, client.RootStepPlan{})
	if err != nil {
		t.Fatalf("resolveAddWallFloor(no runtime): %v", err)
	}
	if targetNoRT != api.LevelProcess || nowNoRT != api.LevelProcess {
		t.Fatalf("resolveAddWallFloor(no runtime) = (%q, %q), want (process, process)", targetNoRT, nowNoRT)
	}

	// 2. EnsureHostRuntime surfaces post-install sandbox.probe failure as ProbeRefreshErr + StepWarn.
	tr := &clienttest.Transport{
		Features: []string{"sandbox", "runtime"},
		Answers: map[string]any{
			api.OpRuntimeStatus: api.RuntimeStatusResult{},
			api.OpRuntimeFetch:  api.RuntimeInstallResult{Installed: []api.RuntimeInstalledFile{{Kind: "vmm", Name: "cloud-hypervisor"}}},
		},
	}
	tr.Fail(api.OpSandboxProbe, &proto.Error{Code: "probe_failed", Message: "probe failed"})
	eng, _ := newIsolatedEngine(t, fakeEngineProvider{name: "fake", lc: clienttest.NewMachine(client.MachineRunning, tr)})
	h := client.Host{Name: "box", Machine: &client.Machine{Provider: "fake", ID: "fake-1"}}
	conn, err := client.Dial(eng.clientCtx(ctx), h, false)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	var warnIDs []string
	obs := FuncObserver{OnStep: func(s Step) {
		if s.State == StepWarn {
			warnIDs = append(warnIDs, s.ID)
		}
	}}
	reachable := true
	capProbe := api.CapProbe{OS: "linux", Arch: "amd64", ReleaseReachable: &reachable}
	manifest := api.RuntimeManifest{
		Runtime: "2026.12.0",
		Items: []api.RuntimeAsset{{
			Name: "cloud-hypervisor", Kind: "vmm", Arch: "amd64", Size: 1024,
			URL: "https://example.invalid/chv", SHA256: strings.Repeat("a", 64),
		}},
	}
	rtRes, err := eng.EnsureHostRuntime(ctx, h, conn, EnsureHostRuntimeRequest{
		Arch:            "amd64",
		Probe:           &capProbe,
		Transport:       tr,
		RuntimeManifest: func() api.RuntimeManifest { return manifest },
	}, obs)
	if err != nil {
		t.Fatalf("EnsureHostRuntime: %v", err)
	}
	if rtRes.ProbeRefreshErr == nil || !slices.Contains(warnIDs, "host.runtime.reprobe") {
		t.Fatalf("expected ProbeRefreshErr and host.runtime.reprobe warn, got err=%v warns=%v", rtRes.ProbeRefreshErr, warnIDs)
	}

	// 3. stepLineWriter bounds partial lines without newlines.
	var emitted []string
	w := newProgressStepWriter(FuncObserver{OnStep: func(s Step) {
		emitted = append(emitted, s.Message)
	}}, "host.runtime.progress")
	if _, err := w.Write([]byte(strings.Repeat("x", maxStepLineBytes+50))); err != nil {
		t.Fatal(err)
	}
	w.Flush()
	if len(emitted) < 2 || len(emitted[0]) != maxStepLineBytes {
		t.Fatalf("stepLineWriter did not bound long line: count=%d firstLen=%d", len(emitted), len(emitted[0]))
	}

	// 4. Hints never echo invalid host names.
	bad := client.Host{Name: "bad; rm -rf /"}
	if hint := RootStepPrintHint(bad.Name, AddHostRequest{}); strings.Contains(hint, "rm -rf") || !strings.Contains(hint, "<host>") {
		t.Fatalf("RootStepPrintHint echoed invalid host name: %q", hint)
	}
	if err := checkRemoveHostMatch(bad, RemoveHostRequest{Destroy: true}); err == nil {
		t.Fatal("expected not_created error")
	} else {
		var ee *Error
		if !errors.As(err, &ee) || strings.Contains(ee.Try.FormatCLI(), "rm -rf") || !strings.Contains(ee.Try.FormatCLI(), "<host>") {
			t.Fatalf("checkRemoveHostMatch hint echoed invalid host name: %q", ee.Try.FormatCLI())
		}
	}
}

func TestMapHostPreservesExplicitZeroModelBudget(t *testing.T) {
	t.Parallel()
	zero := int64(0)
	hZero := MapHost(client.Host{
		Name:    "box",
		Network: &client.PolicyNetwork{ModelBudget: &zero},
		Lock:    &client.LockSettings{Network: &client.LockNetworkSettings{ModelBudget: &zero}},
	})
	rawZero, err := json.Marshal(hZero)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawZero), `"network":{"model_budget":0}`) {
		t.Fatalf("Host.Network dropped explicit model_budget=0: %s", rawZero)
	}

	hNil := MapHost(client.Host{
		Name:    "box",
		Network: &client.PolicyNetwork{Unknown: "deny"},
	})
	rawNil, err := json.Marshal(hNil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawNil), `"model_budget"`) {
		t.Fatalf("Host.Network emitted model_budget when nil: %s", rawNil)
	}
}
