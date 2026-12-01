package cli

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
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
}
