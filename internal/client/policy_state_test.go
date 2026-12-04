package client

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/grant"
)

func TestConcurrentPolicyPendingMutationsPreserveAllUpdates(t *testing.T) {
	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)
	const n = 12
	hosts := make([]string, n)
	for i := range n {
		hosts[i] = fmt.Sprintf("host-%02d", i)
	}
	if err := st.MarkPolicyPending(ctx, hosts, true, nil); err != nil {
		t.Fatalf("initial MarkPolicyPending: %v", err)
	}
	// Clear the even hosts concurrently while marking extra hosts pending.
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i += 2 {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			if err := st.ClearPolicyPending(ctx, name, true, false); err != nil {
				errs <- err
			}
		}(hosts[i])
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent ClearPolicyPending error: %v", err)
	}
	pf := st.LoadPolicyPending()
	for i := range n {
		_, present := pf.Hosts[hosts[i]]
		want := i%2 == 1
		if present != want {
			t.Errorf("host %s pending=%v, want %v (remaining=%d)", hosts[i], present, want, len(pf.Hosts))
		}
	}
}

func TestLoadLaptopLockdownFailsClosedOnReadError(t *testing.T) {
	st := newIsolatedTestStore(t)
	p := st.LaptopLockdownPath()
	// Absent file -> not locked down.
	if rec, ok, err := st.loadLaptopLockdown(); err != nil || ok || rec.Enabled {
		t.Fatalf("absent lockdown = (%+v, %v, %v), want empty/false/nil", rec, ok, err)
	}
	// Replace lockdown.json with a directory (EISDIR read error) -> fails closed!
	if err := os.MkdirAll(p, 0o700); err != nil {
		t.Fatal(err)
	}
	rec, ok, err := st.loadLaptopLockdown()
	if err == nil || !ok || !rec.Enabled || !rec.All {
		t.Fatalf("unreadable lockdown = (%+v, %v, %v), want fail-closed Enabled=true All=true with err", rec, ok, err)
	}
	// Per-host lockdown update must return the read error instead of clobbering.
	if err := st.SetLaptopLockdown(context.Background(), false, "box"); err == nil {
		t.Fatal("SetLaptopLockdown succeeded despite unreadable lockdown.json")
	}
}

func TestApplyLockdownAndPushPolicySurfacePendingWriteErrors(t *testing.T) {
	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)
	// Make policy-pending.json a directory so writing it fails with EISDIR.
	if err := os.MkdirAll(st.PolicyPendingPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	origDial := dialHostForPolicy
	t.Cleanup(func() { dialHostForPolicy = origDial })
	dialHostForPolicy = func(context.Context, Host) (*Conn, error) {
		return nil, errors.New("unreachable")
	}

	hosts := []Host{{Name: "box", SSH: "box"}}
	out, err := ApplyLockdownToHosts(ctx, hosts, "", true)
	if err == nil {
		t.Fatalf("ApplyLockdownToHosts returned nil err despite pending-file EISDIR (unreached=%v)", out.Unreached)
	}
	if len(out.Unreached) != 1 || out.Unreached[0] != "box" {
		t.Errorf("ApplyLockdownToHosts Unreached = %v, want [box]", out.Unreached)
	}

	res, err := PushPolicyToHosts(ctx, hosts, PolicyScope{Kind: "all"}, false)
	if err == nil {
		t.Fatalf("PushPolicyToHosts returned nil err despite pending-file EISDIR (unreached=%v)", res.Unreached)
	}
}

func TestAddConfigPolicyDoorRuleEnforcesLockAndTargetValidation(t *testing.T) {
	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)
	if err := os.MkdirAll(st.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := "[lock]\ndeny = [\"evil.example\"]\n"
	if err := os.WriteFile(st.SettingsPath(), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	// Locked deny target must be refused under the config lock.
	_, _, err := AddConfigPolicyRule(ctx, "all", "", "allow", "evil.example")
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "policy_locked" {
		t.Fatalf("AddConfigPolicyRule on locked target = %v, want policy_locked", err)
	}
	// Invalid wildcard target must be refused before touching config.toml.
	_, _, err = AddConfigPolicyRule(ctx, "all", "", "allow", "*.co.uk")
	if !errors.As(err, &ue) || ue.Kind != KindRefused {
		t.Fatalf("AddConfigPolicyRule on public-suffix wildcard = %v, want KindRefused", err)
	}
	// Valid non-locked target succeeds in the isolated store.
	if _, added, err := AddConfigPolicyRule(ctx, "all", "", "allow", "api.example.com"); err != nil || !added {
		t.Fatalf("AddConfigPolicyRule valid = (added=%v, err=%v), want true, nil", added, err)
	}
}

func TestHostPolicyRuleSerializesAndScopesToStore(t *testing.T) {
	sshDirs(t)
	defaultCtx := context.Background()
	if err := SaveHost(defaultCtx, Host{Name: "box", SSH: "default.invalid"}); err != nil {
		t.Fatal(err)
	}

	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)
	if err := st.SaveHost(ctx, Host{Name: "box", SSH: "isolated.invalid"}); err != nil {
		t.Fatal(err)
	}

	// While LockHost is held, AddHostPolicyRule must refuse with host_busy rather than racing.
	unlock, err := st.LockHost(ctx, "box", "host set")
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, busyErr := AddHostPolicyRule(ctx, "box", "allow", "net", "blocked.example.com", false, false)
	unlock()
	var ue *UserError
	if !errors.As(busyErr, &ue) || ue.Code != "host_busy" {
		t.Fatalf("AddHostPolicyRule while host locked = %v, want host_busy", busyErr)
	}

	// Concurrent AddHostPolicyRule calls must never silently lose a succeeded rule.
	targets := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com"}
	var mu sync.Mutex
	var succeeded []string
	var wg sync.WaitGroup
	for _, tgt := range targets {
		wg.Add(1)
		go func(target string) {
			defer wg.Done()
			_, _, added, err := AddHostPolicyRule(ctx, "box", "allow", "net", target, false, false)
			if err == nil && added {
				mu.Lock()
				succeeded = append(succeeded, target)
				mu.Unlock()
				return
			}
			var uerr *UserError
			if !errors.As(err, &uerr) || (uerr.Code != "host_busy" && uerr.Code != "host_changed") {
				t.Errorf("unexpected AddHostPolicyRule(%s) error: %v", target, err)
			}
		}(tgt)
	}
	wg.Wait()
	if len(succeeded) == 0 {
		t.Fatal("expected at least one concurrent AddHostPolicyRule to succeed")
	}
	h, err := st.FindHost("box")
	if err != nil {
		t.Fatal(err)
	}
	if h.Network == nil || len(h.Network.Allow) != len(succeeded) {
		t.Fatalf("host allow rules = %v, want all %d succeeded rules (%v)", h.Network, len(succeeded), succeeded)
	}
	// Default store host must remain untouched.
	defHost, err := FindHost("box")
	if err != nil {
		t.Fatal(err)
	}
	if defHost.Network != nil && len(defHost.Network.Allow) > 0 {
		t.Fatalf("isolated AddHostPolicyRule mutated default store host: %+v", defHost.Network)
	}
}

func TestDiffSessionLayersIncludesCPUsDiskMaxPasteAndSurfacesMergeError(t *testing.T) {
	cpusOld, cpusNew := 2, 4
	liveLayers := []api.Layer{{
		Kind: api.LayerAll,
		Sandbox: &api.LayerSandbox{
			CPUs:    &cpusOld,
			DiskMax: "10g",
			Paste:   "images-and-pdf",
		},
	}}
	localLayers := []api.Layer{{
		Kind: api.LayerAll,
		Sandbox: &api.LayerSandbox{
			CPUs:    &cpusNew,
			DiskMax: "20g",
			Paste:   "any",
		},
	}}
	diff := DiffSessionLayers("box", Session{ID: "abcd2345", Name: "dev"}, localLayers, liveLayers)
	if diff.MergeError != "" {
		t.Fatalf("unexpected MergeError: %s", diff.MergeError)
	}
	joined := strings.Join(diff.NextStart, "\n")
	for _, want := range []string{"sandbox.cpus: 4", "sandbox.disk_max: 20g", "sandbox.paste: any"} {
		if !strings.Contains(joined, want) {
			t.Errorf("NextStart missing %q; got %v", want, diff.NextStart)
		}
	}

	// Conflicting lock must surface MergeError instead of returning empty silently.
	lockedLayers := []api.Layer{
		{
			Kind: api.LayerAll,
			Lock: &api.Lock{Sandbox: &api.LayerSandbox{Paste: "images-and-pdf"}},
		},
		{
			Kind:    api.LayerProfile,
			Name:    "p",
			Sandbox: &api.LayerSandbox{Paste: "any"},
		},
	}
	badDiff := DiffSessionLayers("box", Session{ID: "abcd2345", Name: "dev"}, lockedLayers, liveLayers)
	if badDiff.MergeError == "" {
		t.Fatalf("expected MergeError on lock conflict, got %+v", badDiff)
	}
}

func TestPolicyConvertClonesPointersIndependently(t *testing.T) {
	keepCaches, lan, sudo, docker, push := true, false, true, false, true
	var budget int64 = 500
	var s Settings
	s.Sandbox.KeepCaches = &keepCaches
	s.Network.LAN = &lan
	s.Network.ModelBudget = &budget
	sbAPI := settingsSandboxToAPI(s)
	nwAPI := settingsNetworkToAPI(s)
	*sbAPI.KeepCaches = false
	*nwAPI.LAN = true
	*nwAPI.ModelBudget = 999
	if !*s.Sandbox.KeepCaches || *s.Network.LAN || *s.Network.ModelBudget != 500 {
		t.Fatal("mutating converted Settings layer pointers mutated source Settings")
	}

	hs := &HostSandbox{KeepCaches: &keepCaches, Sudo: &sudo, Docker: &docker, Push: &push}
	hAPI := hostSandboxToAPI(hs)
	*hAPI.Sudo = false
	*hAPI.Docker = true
	*hAPI.Push = false
	if !*hs.Sudo || *hs.Docker || !*hs.Push {
		t.Fatal("mutating converted HostSandbox layer pointers mutated source HostSandbox")
	}

	lk := &LockSettings{
		Sandbox: &LockSandboxSettings{Sudo: &sudo, Docker: &docker, Push: &push},
		Network: &LockNetworkSettings{LAN: &lan, ModelBudget: &budget},
	}
	lkAPI := lockToAPI(lk)
	*lkAPI.Sandbox.Sudo = false
	*lkAPI.Network.LAN = true
	*lkAPI.Network.ModelBudget = 1
	if !*lk.Sandbox.Sudo || *lk.Network.LAN || *lk.Network.ModelBudget != 500 {
		t.Fatal("mutating converted LockSettings pointers mutated source LockSettings")
	}
}

func TestHasRetryablePolicyFailureUsesTypedCode(t *testing.T) {
	if hasRetryablePolicyFailure([]PolicyPushFailure{{Code: "unknown_op", Error: "unsupported op"}}) {
		t.Error("unknown_op should not be classified as retryable")
	}
	if hasRetryablePolicyFailure([]PolicyPushFailure{{Code: "wall_helper_old", Error: "helper too old"}}) {
		t.Error("wall_helper_old should not be classified as retryable")
	}
	if !hasRetryablePolicyFailure([]PolicyPushFailure{{Code: "hash_mismatch", Error: "conflict"}}) {
		t.Error("hash_mismatch should be classified as retryable")
	}
}

func TestScanBridgeJSONStreamSurfacesMalformedJSON(t *testing.T) {
	var seen []api.PolicyLogEntry
	err := scanBridgeJSONStream(context.Background(), strings.NewReader("{\"action\":\"allow\"}\n{not json\n"), "box", "policy log", func(e api.PolicyLogEntry) error {
		seen = append(seen, e)
		return nil
	})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "protocol" {
		t.Fatalf("scanBridgeJSONStream malformed err = %v, want protocol UserError", err)
	}
	if len(seen) != 1 {
		t.Fatalf("seen = %d, want 1 valid entry before malformed line", len(seen))
	}
}

func TestPolicyConvertPreservesExplicitFalseAndZeroOverrides(t *testing.T) {
	st := newIsolatedTestStore(t)
	if err := os.MkdirAll(st.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := `
[sandbox]
sudo = true
docker = true
push = true

[network]
model_budget = 500

[profiles.strict.sandbox]
sudo = false
docker = false
push = false

[profiles.strict.network]
model_budget = 0
`
	if err := os.WriteFile(st.SettingsPath(), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := st.LoadSettingsRawStrict()
	if err != nil {
		t.Fatalf("LoadSettingsRawStrict: %v", err)
	}
	layers, _, _, err := BuildConfigLayers(s, nil, "", "strict", nil)
	if err != nil {
		t.Fatalf("BuildConfigLayers: %v", err)
	}
	pol, err := grant.Merge(layers, grant.MergeOptions{})
	if err != nil {
		t.Fatalf("grant.Merge: %v", err)
	}
	if pol.Sandbox.Sudo == nil || *pol.Sandbox.Sudo {
		t.Errorf("merged Sudo = %v, want false", pol.Sandbox.Sudo)
	}
	if pol.Sandbox.Docker == nil || *pol.Sandbox.Docker {
		t.Errorf("merged Docker = %v, want false", pol.Sandbox.Docker)
	}
	if pol.Sandbox.Push == nil || *pol.Sandbox.Push {
		t.Errorf("merged Push = %v, want false", pol.Sandbox.Push)
	}
	if pol.Network.ModelBudget == nil || *pol.Network.ModelBudget != 0 {
		t.Errorf("merged ModelBudget = %v, want 0", pol.Network.ModelBudget)
	}
}

func TestApplySetOverrideSupportsClassifierRateAndRDAP(t *testing.T) {
	var layer api.Layer
	if err := ApplySetOverride(&layer, "classifier.rate=0"); err != nil {
		t.Fatalf("classifier.rate=0: %v", err)
	}
	if layer.Classifier == nil || layer.Classifier.Rate == nil || *layer.Classifier.Rate != 0 {
		t.Fatalf("classifier.rate=0 -> %+v", layer.Classifier)
	}
	if err := ApplySetOverride(&layer, "classifier.rate=25"); err != nil {
		t.Fatalf("classifier.rate=25: %v", err)
	}
	if *layer.Classifier.Rate != 25 {
		t.Fatalf("classifier.rate=25 -> %d", *layer.Classifier.Rate)
	}
	if err := ApplySetOverride(&layer, "classifier.rdap=true"); err != nil {
		t.Fatalf("classifier.rdap=true: %v", err)
	}
	if layer.Classifier.RDAP == nil || !*layer.Classifier.RDAP {
		t.Fatalf("classifier.rdap=true -> %+v", layer.Classifier.RDAP)
	}
	for _, bad := range []string{"classifier.rate=-1", "classifier.rate=abc", "classifier.rate=999999", "classifier.rdap=maybe"} {
		var ue *UserError
		if err := ApplySetOverride(&layer, bad); !errors.As(err, &ue) || ue.Kind != KindUsage {
			t.Errorf("ApplySetOverride(%q) = %v, want KindUsage UserError", bad, err)
		}
	}
}

func TestDiffSessionLayersReportsAllLiveNetworkAndClassifierFields(t *testing.T) {
	oldRate, newRate := 10, 30
	oldBudget, newBudget := int64(500), int64(0)
	liveLayers := []api.Layer{{
		Kind: api.LayerAll,
		Network: &api.LayerNetwork{
			Hold:        "20s",
			AskOpen:     "5m",
			ModelBudget: &oldBudget,
			ModelTools:  map[string][]string{"api.anthropic.com": {"web_fetch"}},
		},
		Classifier: &api.LayerClassifier{
			Judge: "none",
			Rate:  &oldRate,
			RDAP:  boolPtr(false),
		},
	}}
	localLayers := []api.Layer{{
		Kind: api.LayerAll,
		Network: &api.LayerNetwork{
			Hold:        "45s",
			AskOpen:     "10m",
			ModelBudget: &newBudget,
			ModelTools:  map[string][]string{"api.anthropic.com": {"web_search"}},
		},
		Classifier: &api.LayerClassifier{
			Judge: "model",
			Rate:  &newRate,
			RDAP:  boolPtr(true),
		},
	}}
	diff := DiffSessionLayers("box", Session{ID: "abcd2345", Name: "dev"}, localLayers, liveLayers)
	if diff.MergeError != "" {
		t.Fatalf("unexpected MergeError: %s", diff.MergeError)
	}
	joined := strings.Join(diff.LiveChanges, "\n")
	for _, want := range []string{
		"network.hold: 20s -> 45s",
		"network.ask_open: 5m -> 10m",
		"network.model_budget: 500 -> 0",
		"+network.model_tools api.anthropic.com:web_search",
		"-network.model_tools api.anthropic.com:web_fetch",
		"classifier.judge: none -> model",
		"classifier.rate: 10 -> 30",
		"classifier.rdap: false -> true",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("LiveChanges missing %q; got:\n%s", want, joined)
		}
	}
}
