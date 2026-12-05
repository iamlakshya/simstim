package client

import (
	"reflect"
	"testing"
)

func TestPolicyConvertLayerFieldsMatchSchema(t *testing.T) {
	checkSubset := func(dst, src reflect.Type, nonLayer map[string]bool) {
		t.Helper()
		dstFields := make(map[string]reflect.Type, dst.NumField())
		for i := range dst.NumField() {
			f := dst.Field(i)
			dstFields[f.Name] = f.Type
			sf, ok := src.FieldByName(f.Name)
			if !ok {
				t.Errorf("%s missing %s field %s", src, dst, f.Name)
				continue
			}
			if sf.Type != f.Type {
				t.Errorf("%s.%s type = %s, want %s (matching %s)", src, f.Name, sf.Type, f.Type, dst)
			}
		}
		for i := range src.NumField() {
			f := src.Field(i)
			if _, ok := dstFields[f.Name]; ok || nonLayer[f.Name] {
				continue
			}
			t.Errorf("%s.%s is not projected into %s (add it to %s or nonLayer)", src, f.Name, dst, dst)
		}
	}

	var s Settings
	checkSubset(
		reflect.TypeFor[PolicySandbox](),
		reflect.TypeFor[HostSandbox](),
		map[string]bool{"MirrorPrivate": true},
	)
	checkSubset(
		reflect.TypeFor[PolicySandbox](),
		reflect.TypeOf(s.Sandbox),
		map[string]bool{"ImagePolicy": true, "MirrorPrivate": true},
	)
	checkSubset(
		reflect.TypeFor[PolicyNetwork](),
		reflect.TypeOf(s.Network),
		nil,
	)
}

func TestPolicyConvertSandboxAndNetworkParity(t *testing.T) {
	if hostSandboxToAPI(nil) != nil || policySandboxToAPI(nil) != nil || policyNetworkToAPI(nil) != nil {
		t.Fatal("nil layer converters must return nil")
	}

	cp := 4
	idleKeep, keepCaches, decoys, sudo, docker, push, lan := true, false, true, false, true, false, true
	var budget int64 = 12345

	ps := PolicySandbox{
		Wall:            "microvm",
		Preset:          "balanced",
		Profile:         "strict",
		System:          "keep",
		Image:           "debian:trixie",
		DiskMax:         "20G",
		Checkpoints:     &cp,
		IdleStop:        "45m",
		IdleKeepMemory:  &idleKeep,
		Paste:           "any",
		PullMax:         "2G",
		CPMax:           "1G",
		CPUs:            6,
		Docker:          &docker,
		Sudo:            &sudo,
		Push:            &push,
		PackageManagers: "strict",
		Shell:           "/bin/bash",
		Memory:          "8G",
		CopyMax:         "128M",
		SeedMax:         "1G",
		KeepCaches:      &keepCaches,
		Decoys:          &decoys,
		MaxRun:          "4h",
		Host:            []any{"box-a", "box-b"},
		Mounts:          []string{"/data:/mnt/data:ro"},
		Secrets:         []string{"OPENAI_API_KEY"},
		SSHKeys:         []string{"DEPLOY_KEY"},
		Include:         []string{".env.example"},
		Keep:            []string{".bash_history"},
		CopyIn:          []string{"~/.gitconfig"},
		Caches:          []string{".cache/go-build"},
		Env:             map[string]string{"FOO": "bar"},
	}

	var hs HostSandbox
	var s Settings
	copyFieldsInto(t, &hs, ps)
	copyFieldsInto(t, &s.Sandbox, ps)

	wantSB := policySandboxToAPI(&ps)
	if got := hostSandboxToAPI(&hs); !reflect.DeepEqual(got, wantSB) {
		t.Fatalf("hostSandboxToAPI mismatch:\ngot:  %#v\nwant: %#v", got, wantSB)
	}
	if got := settingsSandboxToAPI(s); !reflect.DeepEqual(got, wantSB) {
		t.Fatalf("settingsSandboxToAPI mismatch:\ngot:  %#v\nwant: %#v", got, wantSB)
	}

	// Verify nil Host interface and zero CPUs project cleanly without panicking.
	var emptyHost HostSandbox
	if got := hostSandboxToAPI(&emptyHost); got == nil || got.Host != nil || got.CPUs != nil {
		t.Fatalf("empty hostSandboxToAPI = %#v, want non-nil with nil Host and CPUs", got)
	}
	var singleHost HostSandbox
	singleHost.Host = "box-1"
	if got := hostSandboxToAPI(&singleHost); !reflect.DeepEqual(got.Host, []string{"box-1"}) {
		t.Fatalf("single hostSandboxToAPI.Host = %#v, want [box-1]", got.Host)
	}

	pn := PolicyNetwork{
		Allow:         []string{"example.com:443"},
		Deny:          []string{"evil.example"},
		Push:          []string{"github.com/acme/repo"},
		Unknown:       "deny",
		LAN:           &lan,
		Hold:          "15s",
		AskOpen:       "2m",
		UploadBudget:  "32M",
		MinReleaseAge: "7d",
		ModelBudget:   &budget,
		ModelTools:    map[string][]string{"api.anthropic.com": {"web_fetch"}},
	}
	copyFieldsInto(t, &s.Network, pn)
	wantNW := policyNetworkToAPI(&pn)
	gotNW := settingsNetworkToAPI(s)
	if !reflect.DeepEqual(gotNW, wantNW) {
		t.Fatalf("settingsNetworkToAPI mismatch:\ngot:  %#v\nwant: %#v", gotNW, wantNW)
	}
	gotNW.ModelTools["api.anthropic.com"][0] = "mutated"
	if s.Network.ModelTools["api.anthropic.com"][0] != "web_fetch" {
		t.Fatal("mutating settingsNetworkToAPI ModelTools mutated source Settings")
	}
}

func copyFieldsInto(t *testing.T, dstPtr, src any) {
	t.Helper()
	dv := reflect.ValueOf(dstPtr).Elem()
	sv := reflect.ValueOf(src)
	st := sv.Type()
	for i := range st.NumField() {
		name := st.Field(i).Name
		df := dv.FieldByName(name)
		if !df.IsValid() {
			t.Fatalf("%s missing field %s", dv.Type(), name)
		}
		df.Set(sv.Field(i))
	}
}
