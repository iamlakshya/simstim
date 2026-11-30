package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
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

	// NopObserver (input off) returns NeedsAnswer for PromptInstallHelper and saves nothing.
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
			if q.Prompt.ID != PromptInstallHelper.ID {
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
