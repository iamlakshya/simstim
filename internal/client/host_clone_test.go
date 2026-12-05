package client

import (
	"reflect"
	"testing"
	"time"
)

func TestHostCloneDeepCopiesEveryNestedField(t *testing.T) {
	cpInt := 3
	rate := 10
	budget := int64(5000)
	bTrue := true
	bFalse := false

	orig := Host{
		Name:      "box",
		SSH:       "user@box",
		SSHConfig: "~/.ssh/extra",
		Labels:    map[string]string{"env": "dev"},
		Provider:  &Provider{Script: "/bin/prov", WakeOnAttach: true, Cost: "paid"},
		Machine:   &Machine{Provider: "lima", ID: "m1", IdleStop: "30m"},
		Secrets:   []string{"API_KEY"},
		WallFloor: "process",
		Trusted:   true,
		Repos:     "~/src",
		Sandbox: &HostSandbox{
			Wall:           "microvm",
			Checkpoints:    &cpInt,
			IdleKeepMemory: &bTrue,
			Env:            map[string]string{"FOO": "bar"},
			CopyIn:         []string{"a:b"},
			KeepCaches:     &bTrue,
			Decoys:         &bFalse,
			Caches:         []string{".cache"},
			Sudo:           &bFalse,
			Docker:         &bTrue,
			Push:           &bTrue,
			Keep:           []string{".bashrc"},
			SSHKeys:        []string{"id_ed25519"},
			Mounts:         []string{"/tmp:/tmp"},
			Secrets:        []string{"S1"},
			Include:        []string{".env"},
			Host:           []string{"box"},
		},
		Network: &PolicyNetwork{
			Allow:       []string{"api.example.com"},
			Deny:        []string{"evil.example"},
			Push:        []string{"github.com/org/repo"},
			LAN:         &bTrue,
			ModelBudget: &budget,
			ModelTools:  map[string][]string{"api.anthropic.com": {"web_fetch"}},
		},
		Classifier: &ClassifierSettings{
			Judge: "model",
			Rate:  &rate,
			RDAP:  &bTrue,
		},
		Lock: &LockSettings{
			Deny: []string{"bad.example"},
			Sandbox: &LockSandboxSettings{
				Wall:        "microvm",
				Sudo:        &bFalse,
				Docker:      &bFalse,
				Push:        &bFalse,
				Checkpoints: &cpInt,
				Decoys:      &bTrue,
				Host:        []any{"box"},
			},
			Network: &LockNetworkSettings{
				Deny:        []string{"locked.example"},
				LAN:         &bFalse,
				ModelBudget: &budget,
			},
			Classifier: &ClassifierSettings{
				Judge: "none",
				Rate:  &rate,
				RDAP:  &bFalse,
			},
		},
		Prepared: &HostPrepared{Level: "microvm", PreparedAt: time.Unix(1700000000, 0).UTC()},
		Place: &HostPlace{
			Pool:      &bTrue,
			Features:  []string{"gpu"},
			Mandatory: []string{"gpu"},
		},
	}

	cp := orig.Clone()
	if !reflect.DeepEqual(cp, orig) {
		t.Fatalf("Clone() != orig:\ngot:  %#v\nwant: %#v", cp, orig)
	}

	// Verify no top-level pointer/slice/map field on Host aliases orig.
	ov := reflect.ValueOf(orig)
	cv := reflect.ValueOf(cp)
	for i := range ov.NumField() {
		f := ov.Type().Field(i)
		of, cf := ov.Field(i), cv.Field(i)
		switch of.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Map:
			if of.IsNil() {
				t.Fatalf("test fixture left Host.%s nil", f.Name)
			}
			if of.Pointer() == cf.Pointer() {
				t.Fatalf("Host.Clone() aliased field Host.%s", f.Name)
			}
		default:
		}
	}

	// Mutate nested fields in cp and verify orig is unchanged.
	cp.Labels["env"] = "prod"
	cp.Secrets[0] = "MUTATED"
	cp.Provider.Script = "/mutated"
	cp.Machine.IdleStop = "1h"
	*cp.Sandbox.Checkpoints = 99
	*cp.Sandbox.IdleKeepMemory = false
	cp.Sandbox.Env["FOO"] = "mutated"
	cp.Sandbox.Caches[0] = "mutated"
	cp.Network.Allow[0] = "mutated"
	*cp.Network.LAN = false
	*cp.Network.ModelBudget = 1
	cp.Network.ModelTools["api.anthropic.com"][0] = "mutated"
	*cp.Classifier.Rate = 99
	cp.Lock.Deny[0] = "mutated"
	*cp.Lock.Sandbox.Sudo = true
	cp.Lock.Network.Deny[0] = "mutated"
	*cp.Lock.Classifier.RDAP = true
	cp.Prepared.Level = "none"
	*cp.Place.Pool = false
	cp.Place.Features[0] = "mutated"

	if orig.Labels["env"] != "dev" || orig.Secrets[0] != "API_KEY" || orig.Provider.Script != "/bin/prov" ||
		orig.Machine.IdleStop != "30m" || *orig.Sandbox.Checkpoints != 3 || !*orig.Sandbox.IdleKeepMemory ||
		orig.Sandbox.Env["FOO"] != "bar" || orig.Sandbox.Caches[0] != ".cache" || orig.Network.Allow[0] != "api.example.com" ||
		!*orig.Network.LAN || *orig.Network.ModelBudget != 5000 || orig.Network.ModelTools["api.anthropic.com"][0] != "web_fetch" ||
		*orig.Classifier.Rate != 10 || orig.Lock.Deny[0] != "bad.example" || *orig.Lock.Sandbox.Sudo ||
		orig.Lock.Network.Deny[0] != "locked.example" || *orig.Lock.Classifier.RDAP || orig.Prepared.Level != "microvm" ||
		!*orig.Place.Pool || orig.Place.Features[0] != "gpu" {
		t.Fatal("mutating Host.Clone() mutated original Host")
	}
}
