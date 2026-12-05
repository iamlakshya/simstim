package engine

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestValidateAddHostFlags(t *testing.T) {
	t.Parallel()

	floor, imgs, root, err := ValidateAddHostFlags("Process", "Laptop", "Print", false, true, 16, true)
	if err != nil || floor != api.LevelProcess || imgs != api.ImagesFetchLaptop || root != "print" {
		t.Fatalf("valid flags = (%q, %q, %q, %v)", floor, imgs, root, err)
	}

	cases := []struct {
		name             string
		floor            string
		images           string
		root             string
		noSandbox        bool
		separateAccounts bool
		nitroSlots       int
		nitroSlotsSet    bool
		wantCode         string
	}{
		{"bad floor", "steel", "", "", false, false, 0, false, "bad_value"},
		{"bad images", "", "cloud", "", false, false, 0, false, "bad_value"},
		{"bad root-step", "", "", "maybe", false, false, 0, false, "bad_value"},
		{"non-positive nitro-slots", "", "", "", false, false, 0, true, "bad_value"},
		{"no-sandbox with floor", "process", "", "", true, false, 0, false, "bad_flag"},
		{"no-sandbox with root-step", "", "", "skip", true, false, 0, false, "bad_flag"},
		{"no-sandbox with nitro-slots", "", "", "", true, false, 8, true, "bad_flag"},
		{"no-sandbox with separate-accounts", "", "", "", true, true, 0, false, "bad_flag"},
	}
	for _, tc := range cases {
		_, _, _, err := ValidateAddHostFlags(tc.floor, tc.images, tc.root, tc.noSandbox, tc.separateAccounts, tc.nitroSlots, tc.nitroSlotsSet)
		var ee *Error
		if !errors.As(err, &ee) || ee.Code != tc.wantCode || ee.ExitCode() != 2 {
			t.Errorf("%s: err = %v, want code=%s exit=2", tc.name, err, tc.wantCode)
		}
	}
}

func TestEngineAddHostFlowAndTypedSteps(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	tr := &clienttest.Transport{
		Features: []string{"sandbox", api.FeaturePrepare},
		Answers: map[string]any{
			"sandbox.probe": api.CapProbe{
				OS:             "linux",
				Arch:           "amd64",
				User:           "dev",
				UserNS:         true,
				Bwrap:          true,
				MemTotal:       16 << 30,
				MemForSessions: 12 << 30,
				Walls: []api.WallProbe{
					{Driver: "process", Level: api.LevelProcess, OK: true},
				},
			},
			"agents.check": []api.AgentCheck{
				{Kind: "claude", Title: "Claude Code", Installed: true, Login: api.LoginYes},
			},
		},
	}
	m := clienttest.NewMachine(client.MachineRunning, tr)
	eng, st := newIsolatedEngine(t, fakeEngineProvider{name: "fake", lc: m})

	var steps []string
	obs := FuncObserver{
		OnStep: func(s Step) {
			steps = append(steps, s.ID)
		},
	}
	h := client.Host{
		Name:    "box",
		Trusted: true,
		Machine: &client.Machine{Provider: "fake", ID: "fake-box"},
	}
	res, err := eng.AddHost(ctx, AddHostRequest{
		Host:       h,
		InstallYes: true,
		PrepareSandbox: func(_ context.Context, _ *client.Conn, a api.PrepareArgs) (api.PrepareResult, error) {
			return api.PrepareResult{Level: a.Level, Driver: "process", BootMS: 120, Runtime: "2026.11.0", Arch: "amd64"}, nil
		},
	}, obs)
	if err != nil {
		t.Fatalf("AddHost: %v", err)
	}
	if res.Host.WallFloor != api.LevelProcess || res.HelperOutcome != "unchanged" || res.Prepare.BootFailed {
		t.Fatalf("AddHost result = %+v", res)
	}
	if res.Host.Prepared == nil || res.Host.Prepared.Level != api.LevelProcess {
		t.Fatalf("Prepared = %+v, want process", res.Host.Prepared)
	}
	for _, want := range []string{"host.connect", "host.probe", "host.helper.already", "host.setup", "host.doctor", "host.sandbox.probe", "host.test_boot", "host.save"} {
		if !slices.Contains(steps, want) {
			t.Errorf("missing expected step %q in %v", want, steps)
		}
	}
	saved, err := st.FindHost("box")
	if err != nil || saved.WallFloor != api.LevelProcess {
		t.Fatalf("saved host = (%+v, %v)", saved, err)
	}
}

func TestEngineAddHostHelperConsentAndInstall(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	newEng := func() (*Engine, *client.Store) {
		tr := &clienttest.Transport{NoHelper: true}
		m := clienttest.NewMachine(client.MachineRunning, tr)
		return newIsolatedEngine(t, fakeEngineProvider{name: "fake", lc: m})
	}
	h := client.Host{Name: "fresh", Machine: &client.Machine{Provider: "fake", ID: "fake-fresh"}}

	// NopObserver (input off) returns NeedsAnswer for PromptIDInstallHelper and saves nothing.
	eng, st := newEng()
	_, err := eng.AddHost(ctx, AddHostRequest{Host: h, NoSandbox: true}, nil)
	var na *NeedsAnswer
	if !errors.As(err, &na) || na.Flag != "--yes" || na.Field != "install_helper" {
		t.Fatalf("NopObserver err = %v, want NeedsAnswer(--yes / install_helper)", err)
	}
	if _, ferr := st.FindHost("fresh"); ferr == nil {
		t.Fatal("host saved despite NeedsAnswer")
	}

	// Declining install returns cancelled error and saves nothing.
	eng, st = newEng()
	decline := FuncObserver{
		OnAsk: func(context.Context, Question) (Answer, error) {
			return Answer{Confirmed: false}, nil
		},
	}
	_, err = eng.AddHost(ctx, AddHostRequest{Host: h, NoSandbox: true}, decline)
	if !IsCancelled(err) {
		t.Fatalf("decline err = %v, want cancelled", err)
	}
	if _, ferr := st.FindHost("fresh"); ferr == nil {
		t.Fatal("host saved despite cancelled helper install")
	}

	// Approving install installs the helper and saves the host.
	eng, st = newEng()
	var sawExplain, sawInstall bool
	approve := FuncObserver{
		OnStep: func(s Step) {
			switch s.ID {
			case "host.helper.explain":
				sawExplain = true
			case "host.helper.install":
				sawInstall = true
			}
		},
		OnAsk: func(_ context.Context, q Question) (Answer, error) {
			if q.Prompt.ID != PromptIDInstallHelper {
				t.Errorf("unexpected prompt %q", q.Prompt.ID)
			}
			return Answer{Confirmed: true}, nil
		},
	}
	res, err := eng.AddHost(ctx, AddHostRequest{Host: h, NoSandbox: true}, approve)
	if err != nil {
		t.Fatalf("approved AddHost: %v", err)
	}
	if !sawExplain || !sawInstall || res.HelperOutcome != "installed" {
		t.Fatalf("explain=%v install=%v outcome=%q", sawExplain, sawInstall, res.HelperOutcome)
	}
	if _, ferr := st.FindHost("fresh"); ferr != nil {
		t.Fatalf("host not saved after install: %v", ferr)
	}
}

func TestEngineAddHostFloorRefusalBootFailureAndRootSteps(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	kvmLockedProbe := api.CapProbe{
		OS:             "linux",
		Arch:           "amd64",
		Kernel:         "6.12.0",
		User:           "dev",
		UserManager:    true,
		Linger:         true,
		HasSetfacl:     true,
		UserNS:         true,
		Bwrap:          true,
		KVM:            api.KVM{Present: true, Usable: false, Mode: "crw-rw----", Group: "kvm"},
		Sudo:           true,
		MemTotal:       16 << 30,
		MemForSessions: 12 << 30,
		Walls: []api.WallProbe{
			{Driver: "process", Level: api.LevelProcess, OK: true},
			{Driver: "chv", Level: api.LevelMicroVM, OK: false, Facts: map[string]string{"kvm": "present", "kvm_usable": "false"}},
		},
	}

	makeEng := func() (*Engine, *client.Store) {
		tr := &clienttest.Transport{
			Features: []string{"sandbox", api.FeaturePrepare},
			Answers:  map[string]any{"sandbox.probe": kvmLockedProbe},
		}
		m := clienttest.NewMachine(client.MachineRunning, tr)
		return newIsolatedEngine(t, fakeEngineProvider{name: "fake", lc: m})
	}

	// Requesting a higher floor than host supports refuses without saving.
	eng, st := makeEng()
	tooHigh := client.Host{Name: "high", Trusted: true, WallFloor: api.LevelMicroVM, Machine: &client.Machine{Provider: "fake", ID: "fake-high"}}
	_, err := eng.AddHost(ctx, AddHostRequest{Host: tooHigh, RequestedFloor: api.LevelMicroVM, InstallYes: true, RootStepMode: "skip"}, nil)
	var ee *Error
	if !errors.As(err, &ee) || ee.Code != "wall_floor" || ee.ExitCode() != 5 {
		t.Fatalf("too-high floor err = %v, want wall_floor exit 5", err)
	}
	if _, ferr := st.FindHost("high"); ferr == nil {
		t.Fatal("host saved after floor refusal")
	}

	// Untrusted host with --root-step run and Interactive=false is refused.
	eng, _ = makeEng()
	untrusted := client.Host{Name: "shared", Trusted: false, Machine: &client.Machine{Provider: "fake", ID: "fake-shared"}}
	_, err = eng.AddHost(ctx, AddHostRequest{Host: untrusted, InstallYes: true, RootStepMode: "run", Interactive: false}, nil)
	if !errors.As(err, &ee) || ee.Code != "root_step_refused" || ee.ExitCode() != 5 {
		t.Fatalf("untrusted root-step err = %v, want root_step_refused exit 5", err)
	}

	// --root-step print writes script to ScriptDir, and failed test boot clears floor yet still saves host.
	eng, st = makeEng()
	scriptDir := t.TempDir()
	h := client.Host{Name: "bootfail", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-bf"}}
	res, err := eng.AddHost(ctx, AddHostRequest{
		Host:         h,
		InstallYes:   true,
		RootStepMode: "print",
		ScriptDir:    scriptDir,
		PrepareSandbox: func(context.Context, *client.Conn, api.PrepareArgs) (api.PrepareResult, error) {
			return api.PrepareResult{}, errors.New("bwrap failed")
		},
	}, nil)
	if err != nil {
		t.Fatalf("bootfail AddHost err = %v, want nil (host saved without floor)", err)
	}
	if !res.Prepare.BootFailed || res.Host.WallFloor != "" || res.Host.Prepared != nil {
		t.Fatalf("bootfail result = %+v", res)
	}
	if res.Prepare.RootStep != "print" || !strings.HasPrefix(res.Prepare.RootStepScript, scriptDir) {
		t.Fatalf("root step print = (%q, %q)", res.Prepare.RootStep, res.Prepare.RootStepScript)
	}
	if _, statErr := os.Stat(res.Prepare.RootStepScript); statErr != nil {
		t.Fatalf("root step script missing at %s: %v", res.Prepare.RootStepScript, statErr)
	}
	if saved, ferr := st.FindHost("bootfail"); ferr != nil || saved.WallFloor != "" {
		t.Fatalf("saved bootfail = (%+v, %v)", saved, ferr)
	}
}

func TestEngineHostBuildingBlocksScopedToStore(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	eng, st := newIsolatedEngine(t)

	// RemoveUnsavedPin deletes a pin for an unsaved host, keeps one for a saved host.
	for _, name := range []string{"unsaved", "saved"} {
		p, err := st.PinPath(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("pin\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SaveHost(ctx, client.Host{Name: "saved", SSH: "saved"}); err != nil {
		t.Fatal(err)
	}
	eng.RemoveUnsavedPin(ctx, "unsaved")
	eng.RemoveUnsavedPin(ctx, "saved")
	if st.HasPin("unsaved") {
		t.Error("unsaved pin was not removed")
	}
	if !st.HasPin("saved") {
		t.Error("saved pin was wrongly removed")
	}

	// RecordRootStep writes under e's isolated Store.
	if err := eng.RecordRootStep(client.RootStepRecord{Host: "saved", User: "dev", Steps: []string{"kvm-acl"}}); err != nil {
		t.Fatalf("RecordRootStep: %v", err)
	}
	if _, err := os.Stat(st.RootStepsPath("saved")); err != nil {
		t.Fatalf("root-steps.json missing in store: %v", err)
	}
}

func TestPrepareHostAndAddHostLockAndCASGuard(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	tr := &clienttest.Transport{
		Features: []string{"sandbox", api.FeaturePrepare},
		Answers: map[string]any{
			"sandbox.probe": api.CapProbe{
				OS: "linux", Arch: "amd64", User: "dev", UserNS: true, Bwrap: true,
				Walls: []api.WallProbe{{Driver: "process", Level: api.LevelProcess, OK: true}},
			},
		},
	}
	m := clienttest.NewMachine(client.MachineRunning, tr)
	eng, st := newIsolatedEngine(t, fakeEngineProvider{name: "fake", lc: m})
	h := client.Host{Name: "box", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-box"}}
	if err := st.SaveHost(ctx, h); err != nil {
		t.Fatal(err)
	}

	// PrepareHost and AddHost both refuse with host_busy while another command holds the host lock.
	unlock, err := st.LockHost(ctx, "box", "host set")
	if err != nil {
		t.Fatal(err)
	}
	_, err = eng.PrepareHost(ctx, "box", AddHostRequest{InstallYes: true}, nil)
	var ee *Error
	if !errors.As(err, &ee) || ee.Code != "host_busy" {
		unlock()
		t.Fatalf("contended PrepareHost err = %v, want host_busy", err)
	}
	_, err = eng.AddHost(ctx, AddHostRequest{Host: h, InstallYes: true, NoSandbox: true}, nil)
	if !errors.As(err, &ee) || ee.Code != "host_busy" {
		unlock()
		t.Fatalf("contended AddHost err = %v, want host_busy", err)
	}
	// Caller holding LockHeld: true succeeds without deadlocking on the per-host lock.
	if _, err := eng.AddHost(ctx, AddHostRequest{Host: h, InstallYes: true, NoSandbox: true, LockHeld: true}, nil); err != nil {
		unlock()
		t.Fatalf("AddHost with LockHeld=true: %v", err)
	}
	unlock()

	// Concurrent edit during PrepareHost is caught by SaveHostIfUnchanged rather than overwritten.
	_, err = eng.PrepareHost(ctx, "box", AddHostRequest{
		InstallYes: true,
		PrepareSandbox: func(pctx context.Context, _ *client.Conn, a api.PrepareArgs) (api.PrepareResult, error) {
			edited := h
			edited.Labels = map[string]string{"env": "prod"}
			if serr := st.SaveHost(pctx, edited); serr != nil {
				return api.PrepareResult{}, serr
			}
			return api.PrepareResult{Level: a.Level, Driver: "process", BootMS: 10}, nil
		},
	}, nil)
	if !errors.As(err, &ee) || ee.Code != "host_changed" {
		t.Fatalf("concurrently edited PrepareHost err = %v, want host_changed", err)
	}
	saved, err := st.FindHost("box")
	if err != nil || saved.Labels["env"] != "prod" {
		t.Fatalf("concurrent label edit was lost: %+v, %v", saved, err)
	}
}

type baselineTransport struct {
	*clienttest.Transport
}

func (b baselineTransport) Run(ctx context.Context, remote string, stdin io.Reader) ([]byte, error) {
	if strings.Contains(remote, "CRONTAB") {
		var out strings.Builder
		for _, f := range client.BaselineFiles() {
			out.WriteString("FILE\t" + f + "\tMISSING\n")
		}
		out.WriteString("CRONTAB\tNONE\n")
		return []byte(out.String()), nil
	}
	return b.Transport.Run(ctx, remote, stdin)
}

func TestAddHostWarnsOnAgentChecksAndBaselineErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	tr := &clienttest.Transport{}
	tr.Fail("agents.check", &proto.Error{Code: "error", Message: "agents probe broke"})
	m := clienttest.NewMachine(client.MachineRunning, baselineTransport{Transport: tr})
	eng, st := newIsolatedEngine(t, fakeEngineProvider{name: "fake", lc: m})
	h := client.Host{Name: "warnbox", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-warn"}}

	// Place a non-empty directory at BaselinePath so SaveBaseline fails deterministically.
	bp := st.BaselinePath("warnbox")
	if err := os.MkdirAll(filepath.Join(bp, "blocker"), 0o700); err != nil {
		t.Fatal(err)
	}

	var warns []string
	obs := FuncObserver{
		OnStep: func(s Step) {
			if s.State == StepWarn {
				warns = append(warns, s.ID)
			}
		},
	}
	if _, err := eng.AddHost(ctx, AddHostRequest{Host: h, InstallYes: true, NoSandbox: true}, obs); err != nil {
		t.Fatalf("AddHost: %v", err)
	}
	if !slices.Contains(warns, "host.agents.check") {
		t.Errorf("missing host.agents.check StepWarn in %v", warns)
	}
	if !slices.Contains(warns, "host.baseline.save") {
		t.Errorf("missing host.baseline.save StepWarn in %v", warns)
	}

	// Baseline capture failure emits host.baseline.capture StepWarn rather than dropping the error.
	var capWarn string
	_, ok := captureAddBaselineWithWarn(ctx, stubPurgeTransport{
		runFn: func(context.Context, string, io.Reader) ([]byte, error) {
			return nil, errors.New("baseline command failed")
		},
	}, "warnbox", FuncObserver{
		OnStep: func(s Step) {
			if s.State == StepWarn {
				capWarn = s.ID
			}
		},
	})
	if ok || capWarn != "host.baseline.capture" {
		t.Fatalf("captureAddBaselineWithWarn = (ok=%v, warn=%q), want (false, host.baseline.capture)", ok, capWarn)
	}

	// CaptureHostBaseline must report transport errors as warnings instead of discarding them.
	_, gotBL, blWarn := eng.CaptureHostBaseline(ctx, client.Host{
		Name:    "broken-prov",
		Machine: &client.Machine{Provider: "missing-provider", ID: "id-1"},
	})
	if gotBL || !strings.Contains(blWarn, "Could not capture home baseline on broken-prov") {
		t.Fatalf("CaptureHostBaseline(bad transport) = (ok=%v, warn=%q), want (false, warning)", gotBL, blWarn)
	}

	// CaptureHostBaseline and InstallHostHelperWithBaseline surface baseline capture warnings.
	failingBaselineTr := stubPurgeTransport{
		runFn: func(_ context.Context, remote string, _ io.Reader) ([]byte, error) {
			if strings.Contains(remote, "__INSTALLED__") {
				return []byte("__INSTALLED__\n"), nil
			}
			return nil, errors.New("baseline probe denied")
		},
	}
	engBL, _ := newIsolatedEngine(t, fakeEngineProvider{
		name: "fake-bl",
		lc:   clienttest.NewMachine(client.MachineRunning, failingBaselineTr),
	})
	blHost := client.Host{Name: "warnbox", Machine: &client.Machine{Provider: "fake-bl", ID: "m-bl"}}
	_, gotBL, blWarn = engBL.CaptureHostBaseline(ctx, blHost)
	if gotBL || !strings.Contains(blWarn, "baseline probe denied") {
		t.Fatalf("CaptureHostBaseline(cmd fail) = (ok=%v, warn=%q), want (false, baseline probe denied)", gotBL, blWarn)
	}
	_, gotBL, blWarn, installErr := engBL.InstallHostHelperWithBaseline(ctx, blHost, client.Platform{OS: "linux", Arch: "amd64"})
	if installErr != nil {
		// Embedded helper may be absent in unit-test builds; either way blWarn must be populated.
		if !strings.Contains(blWarn, "baseline probe denied") {
			t.Fatalf("InstallHostHelperWithBaseline(cmd fail) warn = %q (err=%v), want baseline probe denied", blWarn, installErr)
		}
	} else if gotBL || !strings.Contains(blWarn, "baseline probe denied") {
		t.Fatalf("InstallHostHelperWithBaseline = (ok=%v, warn=%q), want (false, baseline probe denied)", gotBL, blWarn)
	}

	// Failed AddHost must report RemovePin cleanup errors via observer and
	// returned error while preserving the original add failure.
	pinFailTr := stubPurgeTransport{
		runFn: func(context.Context, string, io.Reader) ([]byte, error) {
			return nil, errors.New("probe refused")
		},
	}
	engPin, stPin := newIsolatedEngine(t, fakeEngineProvider{
		name: "fake-pin",
		lc:   clienttest.NewMachine(client.MachineRunning, pinFailTr),
	})
	pinPath, err := stPin.PinPath("pinbox")
	if err != nil {
		t.Fatal(err)
	}
	engPin.pinHostFn = func(context.Context, client.Host, client.PinOptions) (client.PinResult, error) {
		// Place a non-empty directory at pinPath so RemovePin fails with ENOTEMPTY/EISDIR.
		if err := os.MkdirAll(filepath.Join(pinPath, "blocker"), 0o700); err != nil {
			return client.PinResult{}, err
		}
		return client.PinResult{Created: true, Source: client.PinOnFirstUse, Fingerprint: "SHA256:test"}, nil
	}
	var pinCleanupWarn string
	_, addErr := engPin.AddHost(ctx, AddHostRequest{
		Host: client.Host{Name: "pinbox", Machine: &client.Machine{Provider: "fake-pin", ID: "m-pin"}},
	}, FuncObserver{
		OnStep: func(s Step) {
			if s.ID == "host.pin.cleanup" && s.State == StepWarn {
				pinCleanupWarn = s.Message
			}
		},
	})
	if addErr == nil {
		t.Fatal("AddHost unexpectedly succeeded")
	}
	if !strings.Contains(addErr.Error(), "probe refused") {
		t.Fatalf("AddHost err = %v, lost original probe failure", addErr)
	}
	if !strings.Contains(addErr.Error(), "cannot remove pinned host key") {
		t.Fatalf("AddHost err = %v, dropped RemovePin cleanup failure", addErr)
	}
	if !strings.Contains(pinCleanupWarn, "Try:") || !strings.Contains(pinCleanupWarn, pinPath) {
		t.Fatalf("host.pin.cleanup warn = %q, want pin path %q and Try hint", pinCleanupWarn, pinPath)
	}
	// FromError and UserError extraction must preserve the primary error's
	// classification, message and hint rather than being shadowed by pin cleanup.
	addEE := FromError(addErr)
	if addEE.Code == "cleanup_failed" || !strings.Contains(addEE.Message, "probe refused") || !strings.Contains(addEE.Message, "cannot remove pinned host key") {
		t.Fatalf("FromError(addErr) = %+v, want primary code and both failures", addEE)
	}
	var addUE *client.UserError
	if !errors.As(addErr, &addUE) || addUE.Code != addEE.Code || !strings.Contains(addUE.Msg, "probe refused") {
		t.Fatalf("errors.As(addErr, *UserError) = %+v, want primary error preserved", addUE)
	}
	refusedOrig := &client.UserError{
		Code: "host_key_changed",
		Kind: client.KindRefused,
		Msg:  "host key mismatch",
		Hint: "Verify the host key.",
	}
	combined := engPin.cleanupCreatedPinOnFailure(ctx, "pinbox", NopObserver{}, refusedOrig)
	combEE := FromError(combined)
	if combEE.Code != "host_key_changed" || combEE.Kind != client.KindRefused || combEE.Try.FormatCLI() != "Verify the host key." ||
		!strings.Contains(combEE.Message, "host key mismatch") || !strings.Contains(combEE.Message, "cannot remove pinned host key") {
		t.Fatalf("FromError(combined) = %+v, want host_key_changed KindRefused with both messages", combEE)
	}
	if !errors.Is(combined, refusedOrig) {
		t.Fatalf("errors.Is(combined, refusedOrig) = false, want true")
	}
	plainOrig := errors.New("plain probe failure")
	combinedPlain := engPin.cleanupCreatedPinOnFailure(ctx, "pinbox", NopObserver{}, plainOrig)
	plainEE := FromError(combinedPlain)
	if plainEE.Code != "internal" || !strings.Contains(plainEE.Message, "plain probe failure") || !strings.Contains(plainEE.Message, "cannot remove pinned host key") || !errors.Is(combinedPlain, plainOrig) {
		t.Fatalf("FromError(combinedPlain) = %+v, want internal preserving plain error", plainEE)
	}
}

func TestResolveLauncherRequirementHonestReleaseError(t *testing.T) {
	t.Parallel()
	capProbe := api.CapProbe{OS: "linux", Arch: "amd64", User: "dev"}
	_, _, err := resolveLauncherRequirement(nil, "box", "amd64", capProbe, nil, true)
	var ee *Error
	if !errors.As(err, &ee) {
		t.Fatalf("resolveLauncherRequirement err = %T (%v), want *Error", err, err)
	}
	if ee.Code != "launcher_unavailable" || ee.Kind != client.KindFailed {
		t.Fatalf("err = {Code:%q Kind:%v}, want launcher_unavailable / KindFailed", ee.Code, ee.Kind)
	}
	if !strings.Contains(ee.Message, "not available in this release build") ||
		!strings.Contains(ee.Message, "ships separately") ||
		!strings.Contains(ee.Message, "outside security review") {
		t.Fatalf("message = %q, want honest release-build and review explanation", ee.Message)
	}
	hint := ee.Try.FormatCLI()
	if !strings.Contains(hint, "Omit --separate-accounts") || !strings.Contains(hint, "build from source") {
		t.Fatalf("hint = %q, want actionable omit / build-from-source guidance", hint)
	}
	if strings.Contains(hint, "Use a release build that ships") {
		t.Fatalf("hint = %q, must not direct users to a release build that does not ship the launcher", hint)
	}
}
