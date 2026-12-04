package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckConfigValidatesHostProfileAndSSHKeysWhenConfigMissingOrEmpty(t *testing.T) {
	t.Parallel()
	hostsTOML := `[[host]]
name = "box"
ssh = "box"

[host.sandbox]
profile = "missing_profile"
ssh_keys = ["MISSING_KEY"]
`
	for _, tc := range []struct {
		name      string
		cfgTOML   *string
		wantError bool
	}{
		{name: "config.toml absent", cfgTOML: nil, wantError: true},
		{name: "config.toml without secrets or profiles", cfgTOML: ptrString("[ui]\nmotion = \"off\"\n"), wantError: true},
		{name: "config.toml broken syntax suppresses cascade", cfgTOML: ptrString("[ui\n"), wantError: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			eng, cfgDir := newConfigTestEngine(t)
			if tc.cfgTOML != nil {
				if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(*tc.cfgTOML), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(cfgDir, "hosts.toml"), []byte(hostsTOML), 0o600); err != nil {
				t.Fatal(err)
			}
			rep := eng.CheckConfig(context.Background(), CheckConfigRequest{})
			var sawProfile, sawKey bool
			for _, f := range rep.Findings {
				if strings.Contains(f.Message, `unknown profile "missing_profile"`) {
					sawProfile = true
				}
				if strings.Contains(f.Message, `unknown secret "MISSING_KEY"`) {
					sawKey = true
				}
			}
			if sawProfile != tc.wantError || sawKey != tc.wantError {
				t.Fatalf("sawProfile=%v sawKey=%v, want %v; findings=%+v", sawProfile, sawKey, tc.wantError, rep.Findings)
			}
		})
	}
}

func TestCheckConfigUnifiesHostAndLockNetworkAndClassifierValidation(t *testing.T) {
	t.Parallel()

	// 1. Unified error codes on [host.network], [lock.network], [lock].deny, and
	// incomplete classifier judge when host/lock sets unknown = "classify".
	eng, cfgDir := newConfigTestEngine(t)
	cfgTOML := `[classifier]
judge = "model"

[lock]
deny = ["not a valid target!!!"]

[lock.network]
unknown = "bogus"
deny = ["also invalid!!!"]

[lock.classifier]
judge = "none"
`
	hostsTOML := `[[host]]
name = "box"
ssh = "box"

[host.network]
unknown = "classify"
hold = "forever"
ask_open = "never"

[host.lock.network]
unknown = "nope"
`
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(cfgTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "hosts.toml"), []byte(hostsTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := eng.CheckConfig(context.Background(), CheckConfigRequest{})
	if rep.OK {
		t.Fatalf("expected invalid config, got OK")
	}
	codes := map[string]int{}
	for _, f := range rep.Findings {
		codes[f.Code]++
	}
	for code, wantMin := range map[string]int{
		"network_unknown_invalid":  2, // lock.network + host.lock.network
		"network_hold_invalid":     1, // host.network
		"network_ask_open_invalid": 1, // host.network
		"bad_target":               2, // lock.deny + lock.network.deny
		"classifier_invalid":       1, // host.network unknown=classify with incomplete base judge=model
	} {
		if codes[code] < wantMin {
			t.Errorf("code %q count = %d, want >= %d\nfindings = %+v", code, codes[code], wantMin, rep.Findings)
		}
	}

	// 2. Host inherits base classifier from config.toml when host.network sets
	// unknown = " classify ", and scoped deny rules work in [lock].deny.
	eng2, cfgDir2 := newConfigTestEngine(t)
	goodCfg := `[classifier]
judge = "command"
command = "/usr/local/bin/judge"

[lock]
deny = ["POST evil.example/upload"]
`
	goodHosts := `[[host]]
name = "box"
ssh = "box"

[host.network]
unknown = " classify "

[host.classifier]
timeout = "5s"
`
	if err := os.WriteFile(filepath.Join(cfgDir2, "config.toml"), []byte(goodCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir2, "hosts.toml"), []byte(goodHosts), 0o600); err != nil {
		t.Fatal(err)
	}
	rep2 := eng2.CheckConfig(context.Background(), CheckConfigRequest{})
	if !rep2.OK || len(rep2.Findings) != 0 {
		t.Fatalf("expected valid host classify inheriting base judge, got %+v", rep2)
	}

	// 3. [host.classifier] setting incomplete judge="command" under base
	// unknown="classify" is caught with classifier_invalid.
	eng3, cfgDir3 := newConfigTestEngine(t)
	baseClassifyCfg := `[network]
unknown = "classify"
`
	incompleteCmdHosts := `[[host]]
name = "box"
ssh = "box"

[host.classifier]
judge = "command"
`
	if err := os.WriteFile(filepath.Join(cfgDir3, "config.toml"), []byte(baseClassifyCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir3, "hosts.toml"), []byte(incompleteCmdHosts), 0o600); err != nil {
		t.Fatal(err)
	}
	rep3 := eng3.CheckConfig(context.Background(), CheckConfigRequest{})
	if rep3.OK {
		t.Fatalf("expected incomplete host.classifier judge=command under base unknown=classify to fail")
	}
	var sawClsErr bool
	for _, f := range rep3.Findings {
		if f.Code == "classifier_invalid" {
			sawClsErr = true
		}
	}
	if !sawClsErr {
		t.Fatalf("expected classifier_invalid finding, got %+v", rep3.Findings)
	}

	// 4. Wildcard repo layer supplying classifier.command satisfies completeness
	// for an exact repo layer selecting unknown="classify" and judge="command",
	// while an exact repo without any inherited command is still rejected.
	eng4, cfgDir4 := newConfigTestEngine(t)
	wildInheritCfg := `[repos."github.com/acme/*".classifier]
command = "/usr/local/bin/judge"

[repos."github.com/acme/api".network]
unknown = "classify"

[repos."github.com/acme/api".classifier]
judge = "command"
`
	if err := os.WriteFile(filepath.Join(cfgDir4, "config.toml"), []byte(wildInheritCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	rep4 := eng4.CheckConfig(context.Background(), CheckConfigRequest{})
	if !rep4.OK || len(rep4.Findings) != 0 {
		t.Fatalf("wildcard repo classifier inheritance rejected valid config: %+v", rep4)
	}

	eng5, cfgDir5 := newConfigTestEngine(t)
	wildIncompleteCfg := `[repos."github.com/acme/*".network]
unknown = "classify"

[repos."github.com/acme/api".classifier]
judge = "command"
`
	if err := os.WriteFile(filepath.Join(cfgDir5, "config.toml"), []byte(wildIncompleteCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	rep5 := eng5.CheckConfig(context.Background(), CheckConfigRequest{})
	if rep5.OK {
		t.Fatalf("expected wildcard unknown=classify + exact judge=command without command to fail")
	}
	var sawWildErr bool
	for _, f := range rep5.Findings {
		if f.Code == "classifier_invalid" {
			sawWildErr = true
		}
	}
	if !sawWildErr {
		t.Fatalf("expected classifier_invalid for incomplete wildcard+exact repo, got %+v", rep5.Findings)
	}
}

func ptrString(s string) *string { return &s }
