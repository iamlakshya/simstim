package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/onboard"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/supply"
)

func TestHostSetDrainUpdatesHostAndOfflineHostLs(t *testing.T) {
	_, tr := withFake(t, nil)
	tr.Features = []string{api.FeatureDrain, "sandbox"}
	var gotDrains []api.DrainArgs
	tr.OnDrain = func(a api.DrainArgs) { gotDrains = append(gotDrains, a) }

	ctx := context.Background()
	if err := saveHost(ctx, client.Host{
		Name:    "box",
		Machine: &client.Machine{Provider: "fake", ID: "fake-box"},
	}); err != nil {
		t.Fatal(err)
	}

	// Bad drain values fail with exit code 2 before dialling.
	if got, code := lineErr(t, "host", "set", "box", "drain="); code != 2 || !strings.Contains(got, "needs a reason") {
		t.Fatalf("drain= exit %d:\n%s", code, got)
	}
	if got, code := lineErr(t, "host", "set", "box", "drain=purge"); code != 2 || !strings.Contains(got, "reserved") {
		t.Fatalf("drain=purge exit %d:\n%s", code, got)
	}
	if len(gotDrains) != 0 {
		t.Fatalf("bad values dialled host: %+v", gotDrains)
	}

	// Drain on.
	errOut := okSaid(t, "host", "set", "box", "drain=reboot")
	if !strings.Contains(errOut, "box: draining (reboot).") {
		t.Fatalf("drain=reboot stderr = %q", errOut)
	}
	if len(gotDrains) != 1 || !gotDrains[0].On || gotDrains[0].Reason != "reboot" {
		t.Fatalf("host.drain args = %+v", gotDrains)
	}

	// host ls shows cached drain state without dialling the host.
	reqsBefore := len(tr.Requests())
	lsOut := ok(t, "host", "ls")
	if !strings.Contains(lsOut, "[draining (reboot)]") {
		t.Fatalf("host ls while drained:\n%s", lsOut)
	}
	if len(tr.Requests()) != reqsBefore {
		t.Fatalf("host ls dialled host (%d -> %d requests)", reqsBefore, len(tr.Requests()))
	}

	// Drain off clears cached drain state.
	errOut = okSaid(t, "host", "set", "box", "drain=off")
	if !strings.Contains(errOut, "box: drain off.") {
		t.Fatalf("drain=off stderr = %q", errOut)
	}
	if len(gotDrains) != 2 || gotDrains[1].On {
		t.Fatalf("host.drain after off = %+v", gotDrains)
	}
	lsOut = ok(t, "host", "ls")
	if strings.Contains(lsOut, "draining") {
		t.Fatalf("host ls after drain=off still shows draining:\n%s", lsOut)
	}
}

func TestHostDoctorAndShowRenderHealthAndJSON(t *testing.T) {
	_, tr := withFake(t, nil)
	tr.Features = []string{"sandbox", api.FeatureDrain}
	oldManifest := runtimeManifestFunc
	runtimeManifestFunc = func() api.RuntimeManifest { return api.RuntimeManifest{} }
	t.Cleanup(func() { runtimeManifestFunc = oldManifest })

	since := time.Now().UTC().Add(-5 * time.Minute)
	tr.Answers = map[string]any{
		api.OpDoctor: api.HostInfo{
			Hostname: "box",
			OS:       "linux",
			Arch:     "amd64",
			Distro:   "Fake Linux",
			CPUs:     4,
			MemTotal: 8 << 30,
			DiskFree: 40 << 30,
			Version:  client.HelperVersion(),
			Agents:   map[string]string{"shell": "/bin/sh"},
			HostTime: time.Now().UTC().Add(-15 * time.Minute),
			Drain:    &api.DrainResult{Draining: true, Reason: "reboot", Since: &since},
			Health: []api.Health{
				{ID: "drain", Severity: api.HealthBlocksNew, Text: "draining (reboot)", Try: brand.Name + " host set <host> drain=off"},
				{ID: "reboot", Severity: api.HealthWarn, Text: "host needs a reboot", Try: "restart <host>"},
			},
		},
		api.OpSandboxProbe: api.CapProbe{
			OS: "linux", Arch: "amd64",
			Walls: []api.WallProbe{{Driver: "bwrap", Level: api.LevelProcess, OK: true}},
		},
	}

	ctx := context.Background()
	if err := saveHost(ctx, client.Host{
		Name:      "box",
		WallFloor: api.LevelMicroVM,
		Prepared:  &client.HostPrepared{Arch: "amd64", Level: api.LevelMicroVM},
		Machine:   &client.Machine{Provider: "fake", ID: "fake-box"},
	}); err != nil {
		t.Fatal(err)
	}

	// host doctor text & --json.
	docOut, docErr, err := runApart(t, "host", "doctor", "box")
	if err != nil {
		t.Fatalf("host doctor: %v\n%s", err, docErr)
	}
	for _, want := range []string{"Health on box:", "drain", "draining (reboot)", "level-drift", "clock", "reboot"} {
		if !strings.Contains(docOut, want) {
			t.Errorf("host doctor output lacks %q:\n%s", want, docOut)
		}
	}
	if !strings.Contains(docErr, "Try: "+brand.Name+" host set box drain=off") {
		t.Errorf("host doctor stderr lacks substituted drain hint:\n%s", docErr)
	}

	docJSON := okJSON(t, "host", "doctor", "box", "--json")
	checkJSON(t, "host doctor --json with health", docJSON, false)
	var docObj map[string]any
	if err := json.Unmarshal([]byte(docJSON), &docObj); err != nil {
		t.Fatal(err)
	}
	if docObj["drain"] == nil || docObj["health"] == nil || docObj["host_time"] == nil {
		t.Fatalf("host doctor --json missing drain/health/host_time:\n%s", docJSON)
	}

	// host show text & --json.
	showOut, _, err := runApart(t, "host", "show", "box")
	if err != nil {
		t.Fatalf("host show: %v", err)
	}
	for _, want := range []string{"Drain       draining (reboot)", "Health on box:", "level-drift"} {
		if !strings.Contains(showOut, want) {
			t.Errorf("host show output lacks %q:\n%s", want, showOut)
		}
	}
	showJSON := okJSON(t, "host", "show", "box", "--json")
	checkJSON(t, "host show --json with health", showJSON, false)
}

func TestLsAndShowMarkOutdatedRuntime(t *testing.T) {
	restore := client.OverrideRuntimeManifest(func() api.RuntimeManifest {
		return api.RuntimeManifest{
			Runtime: "2026.11.29",
			Items: []api.RuntimeAsset{{
				Kind: supply.KindVMM, Name: "cloud-hypervisor", Version: "51.1",
			}},
		}
	})
	defer restore()

	_, _ = withFake(t, []client.Session{{
		ID: "abcd2345", Name: "oldvm", Agent: "shell", Cwd: "/work",
		State: api.StateWorking, Alive: true,
		Wall: &api.WallInfo{Level: api.LevelMicroVM, Driver: "cloud-hypervisor", Runtime: "2026.10.01", Version: "50.0"},
	}})
	if err := saveHost(context.Background(), client.Host{
		Name:    "box",
		Machine: &client.Machine{Provider: "fake", ID: "fake-box"},
	}); err != nil {
		t.Fatal(err)
	}

	lsOut := ok(t, "ls")
	if !strings.Contains(lsOut, "outdated") {
		t.Errorf("ls output missing outdated mark:\n%s", lsOut)
	}
	showOut := ok(t, "show", "box/abcd2345")
	if !strings.Contains(showOut, "Runtime         outdated: end the session when it is idle and start a new one") {
		t.Errorf("show output missing outdated runtime line:\n%s", showOut)
	}
}

func TestNewEnrichesDrainingErrorWithHostName(t *testing.T) {
	_, tr := withFake(t, nil)
	tr.Fail("new", &proto.Error{
		Code:    "draining",
		Message: "this host is draining (reboot), so it takes no new sandboxes",
		Hint:    brand.Name + " host set <host> drain=off, or pick another host",
	})
	if err := saveHost(context.Background(), client.Host{
		Name:    "box",
		Machine: &client.Machine{Provider: "fake", ID: "fake-box"},
	}); err != nil {
		t.Fatal(err)
	}
	got, code := lineErr(t, "new", "box", "--detach", "--wall", "none", "--downgrade")
	if code == 0 {
		t.Fatalf("expected draining error, got exit 0:\n%s", got)
	}
	if !strings.Contains(got, "box is draining (reboot)") || !strings.Contains(got, "host set box drain=off") {
		t.Fatalf("draining error did not substitute host name:\n%s", got)
	}
}

func TestAppliedBeforeRemoteExcludesDrainAndQuotesConfirmHint(t *testing.T) {
	items := []hostSetting{
		{key: "label.env", val: "prod", labelKey: "env"},
		{key: "idle", val: "30m"},
		{key: "drain", val: "reboot"},
	}
	got := appliedBeforeRemote(items, true)
	want := []string{"label.env=prod"}
	if !slices.Equal(got, want) {
		t.Fatalf("appliedBeforeRemote = %v, want %v (must exclude drain and remote idle)", got, want)
	}

	err := validateHostSetConfirm("box", []string{"label.note=hello world", "label.cmd=$(id)"}, parsedHostSettings{}, "box")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "bad_value" {
		t.Fatalf("validateHostSetConfirm = %v, want bad_value", err)
	}
	if !strings.Contains(ue.Hint, "'label.note=hello world'") || !strings.Contains(ue.Hint, "'label.cmd=$(id)'") {
		t.Fatalf("validateHostSetConfirm hint did not shell-quote pairs: %q", ue.Hint)
	}

	// Agy #5: idle=<v> trims surrounding whitespace and newlines before saving.
	parsed, err := parseHostSettings(client.Host{
		Name:    "box",
		Machine: &client.Machine{Provider: "lima", ID: "m1"},
	}, []string{"idle= 2h\n"})
	if err != nil || parsed.wantIdle == nil || *parsed.wantIdle != "2h" || parsed.items[0].val != "2h" {
		t.Fatalf("parseHostSettings(idle with whitespace) = (%+v, %v), want trimmed 2h", parsed, err)
	}

	// Agy #10: wrapDrainApplyError preserves KindRefused, KindNeedsAnswer and KindCancelled.
	refused := &client.UserError{Msg: "host key changed", Hint: "Run host rekey.", Code: "host_key_changed", Kind: client.KindRefused}
	wrapped := wrapDrainApplyError("box", "reboot", []hostSetting{{key: "label.env", val: "prod", labelKey: "env"}, {key: "drain", val: "reboot"}}, refused)
	var wue *client.UserError
	if !errors.As(wrapped, &wue) || wue.Kind != client.KindRefused || wue.Code != "host_key_changed" || wue.Hint != "Run host rekey." {
		t.Fatalf("wrapDrainApplyError(KindRefused) = %#v, want preserved KindRefused/host_key_changed", wrapped)
	}
	if !errors.Is(wrapDrainApplyError("box", "reboot", items, context.Canceled), context.Canceled) {
		t.Fatal("wrapDrainApplyError dropped context.Canceled")
	}
}

func TestHostDefaultEmptyRestoreFailedShowSanitisePrepareWarnAndRmChanges(t *testing.T) {
	_, tr := withFake(t, nil)
	ctx := context.Background()
	h := client.Host{Name: "box", Machine: &client.Machine{Provider: "fake", ID: "fake-box"}}
	if err := saveHost(ctx, h); err != nil {
		t.Fatal(err)
	}
	if err := client.DefaultStore().SaveDefaultHost(ctx, "box"); err != nil {
		t.Fatal(err)
	}

	// Agy #4: host default "" must fail with exit 2 and keep saved default.
	if got, code := lineErr(t, "host", "default", "  "); code != 2 || !strings.Contains(got, "cannot be empty") {
		t.Fatalf("host default blank: code=%d err=%q", code, got)
	}
	if def, _, err := client.DefaultStore().EffectiveDefaultHost(); err != nil || def != "box" {
		t.Fatalf("default host after empty arg = (%q, %v), want box", def, err)
	}

	// Codex #6: host restore exits 1 when any item has Action=="failed" (text and JSON), 0 for skipped/started.
	tr.Answers = map[string]any{
		"restore": []api.RestoreResult{
			{ID: "a2b3c4d5", Name: "s1", Action: "failed", Why: "image missing"},
			{ID: "e2f3g4h5", Name: "s2", Action: "skipped", Why: "stopped"},
		},
	}
	outText, errText, codeText := mainRun(t, "host", "restore", "box")
	if codeText != 1 || !strings.Contains(outText, "s1") || !strings.Contains(errText, "could not restore 1 session") {
		t.Fatalf("host restore text failed item: code=%d out=%q err=%q", codeText, outText, errText)
	}
	outJSON, _, codeJSON := mainRun(t, "host", "restore", "box", "--json")
	if codeJSON != 1 || !strings.Contains(outJSON, `"action": "failed"`) {
		t.Fatalf("host restore json failed item: code=%d out=%q", codeJSON, outJSON)
	}
	tr.Answers["restore"] = []api.RestoreResult{{ID: "e2f3g4h5", Name: "s2", Action: "skipped", Why: "stopped"}}
	if _, _, codeOK := mainRun(t, "host", "restore", "box", "--json"); codeOK != 0 {
		t.Fatalf("host restore skipped-only exited %d, want 0", codeOK)
	}

	// Agy #11 + #13: fetchHostShowOnce propagates outer cancellation on Dial; renderHostShow sanitises error text.
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := fetchHostShowOnce(cancelCtx, cancelCtx, h); !errors.Is(err, context.Canceled) {
		t.Fatalf("fetchHostShowOnce(cancelled) err = %v, want context.Canceled", err)
	}
	var showOut, showErr bytes.Buffer
	showCmd := RootWithIO(&IOStreams{Out: &showOut, ErrOut: &showErr})
	_ = renderHostShow(showCmd, h, hostShowState{
		reachable: false,
		dialErr:   errors.New("bad\x1b[31mframe\x1b]0;title\x07"),
	}, false)
	if strings.Contains(showOut.String(), "\x1b") || strings.Contains(showErr.String(), "\x1b") {
		t.Fatalf("renderHostShow emitted raw escape sequences: out=%q err=%q", showOut.String(), showErr.String())
	}

	// Agy #14: hostAddObserverWithJSON renders StepWarn in text and emits JSON WarningLine in JSON mode.
	var textW, jsonW bytes.Buffer
	obs := hostAddObserverWithJSON(&textW, &jsonW, nil, nil, nil)
	obs.Step(engine.Step{ID: "host.baseline.save", State: engine.StepWarn, Message: "could not save baseline"})
	if !strings.Contains(textW.String(), "! could not save baseline") {
		t.Fatalf("human observer dropped StepWarn: %q", textW.String())
	}
	if !strings.Contains(jsonW.String(), `"code":"host.baseline.save"`) || !strings.Contains(jsonW.String(), `"warning"`) {
		t.Fatalf("JSON observer dropped StepWarn: %q", jsonW.String())
	}

	// Agy #9: recordRemovedHostChanges preserves completed destructive changes on cancel.
	var log onboard.Log
	if !recordRemovedHostChanges(&log, engine.RemoveHostResult{Host: "box", Destroyed: true, Provider: "lima", MachineID: "m1"}) {
		t.Fatal("recordRemovedHostChanges returned false for Destroyed=true")
	}
	if lines := log.Lines(); len(lines) != 1 || !strings.Contains(lines[0], "deleted the lima machine m1") {
		t.Fatalf("recorded host rm changes = %v", lines)
	}

	// Codex #2: confirmRaiseTrust rejects pin-file changes that happen during the confirmation prompt.
	st := client.DefaultStore()
	pinPath, err := st.PinPath("box")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(pinPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pinPath, []byte("box ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantTrust := true
	tr.Answers = map[string]any{}
	mutateIn := &pinMutatingReader{
		pinPath: pinPath,
		newData: "box ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\n",
		reply:   strings.NewReader("box\n"),
	}
	p := &prompter{in: mutateIn, out: &bytes.Buffer{}, on: true}
	err = confirmRaiseTrust(ctx, st, p, h, parsedHostSettings{wantTrusted: &wantTrust}, "")
	var trustUE *client.UserError
	if !errors.As(err, &trustUE) || trustUE.Code != "host_identity_changed" || trustUE.Kind != client.KindRefused {
		t.Fatalf("confirmRaiseTrust after pin change = %#v, want host_identity_changed KindRefused", err)
	}
}

type pinMutatingReader struct {
	pinPath string
	newData string
	mutated bool
	reply   *strings.Reader
}

func (r *pinMutatingReader) Read(p []byte) (int, error) {
	if !r.mutated {
		r.mutated = true
		_ = os.WriteFile(r.pinPath, []byte(r.newData), 0o600)
	}
	return r.reply.Read(p)
}
