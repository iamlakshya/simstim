package client

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestWithPackageSettingsPreservesMergedPolicyFalseAndZeroOverrides(t *testing.T) {
	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)
	if err := os.MkdirAll(st.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	// Global config enables sudo, docker, keep-system, and model_budget.
	cfg := "[sandbox]\nsudo = true\ndocker = true\nsystem = \"keep\"\n[network]\nmodel_budget = 5000\n"
	if err := os.WriteFile(st.SettingsPath(), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	tTrue, tFalse := true, false
	var zeroBudget int64
	var globalBudget int64 = 5000
	layers := []api.Layer{
		{
			Kind:    api.LayerAll,
			Sandbox: &api.LayerSandbox{Sudo: &tTrue, Docker: &tTrue, System: api.SandboxSystemKeep},
			Network: &api.LayerNetwork{ModelBudget: &globalBudget},
		},
		{
			Kind:    api.LayerSession,
			Sandbox: &api.LayerSandbox{Sudo: &tFalse, Docker: &tFalse, System: api.SandboxSystemReset},
			Network: &api.LayerNetwork{ModelBudget: &zeroBudget},
		},
	}

	got, err := withPackageSettingsContext(ctx, NewArgs{
		Wall:   "microvm",
		Layers: layers,
	})
	if err != nil {
		t.Fatalf("withPackageSettingsContext: %v", err)
	}
	if got.Sudo {
		t.Error("withPackageSettings re-enabled Sudo despite explicit false in resolved layers")
	}
	if got.Docker {
		t.Error("withPackageSettings re-enabled Docker despite explicit false in resolved layers")
	}
	if got.KeepSystem {
		t.Error("withPackageSettings re-enabled KeepSystem despite explicit fresh in resolved layers")
	}
	if got.ModelBudget != 0 {
		t.Errorf("ModelBudget = %d, want 0 from resolved layer override", got.ModelBudget)
	}
}

func TestWithPackageSettingsUsesCanonicalLayersForProfilesReposAndLocks(t *testing.T) {
	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)
	if err := os.MkdirAll(st.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := `
[lock.network]
unknown = "deny"

[repos."github.com/acme/*".sandbox]
package_managers = "strict"

[repos."github.com/acme/*".sandbox.env]
REPO_ENV = "from-repo"

[profiles.strict.network]
model_budget = 5000
upload_budget = "10M"
min_release_age = "14d"

[profiles.strict.sandbox]
package_managers = "off"
keep = ["node_modules"]

[network.model_tools]
"api.anthropic.com" = ["web_search", "web_fetch"]

[profiles.strict.network.model_tools]
"api.anthropic.com" = ["!web_search"]
`
	if err := os.WriteFile(st.SettingsPath(), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	host := &Host{
		Name: "box",
		Network: &PolicyNetwork{
			Allow: []string{"host-allow.example"},
		},
	}
	got, err := withPackageSettingsForHost(ctx, host, NewArgs{
		Wall:    "process",
		Repo:    "github.com/acme/app",
		Profile: "strict",
	})
	if err != nil {
		t.Fatalf("withPackageSettingsForHost(profile+repo+host): %v", err)
	}
	if got.ModelBudget != 5000 || got.UploadBudget != "10M" || got.MinReleaseAge != "14d" || got.PackageManagers != "off" {
		t.Fatalf("merged profile/repo settings = (model=%d upload=%q age=%q pkg=%q), want (5000, 10M, 14d, off)",
			got.ModelBudget, got.UploadBudget, got.MinReleaseAge, got.PackageManagers)
	}
	if got.SandboxEnv["REPO_ENV"] != "from-repo" || len(got.Keep) != 1 || got.Keep[0] != "node_modules" {
		t.Fatalf("merged env/keep = (%+v, %v), want REPO_ENV=from-repo and [node_modules]", got.SandboxEnv, got.Keep)
	}
	if len(got.NetworkAllow) != 1 || got.NetworkAllow[0] != "host-allow.example" {
		t.Fatalf("merged host NetworkAllow = %v, want [host-allow.example]", got.NetworkAllow)
	}
	if tools := got.NetworkModelTools["api.anthropic.com"]; len(tools) != 1 || tools[0] != "web_fetch" {
		t.Fatalf("merged model_tools[api.anthropic.com] = %v, want [web_fetch] after !web_search drop", tools)
	}
	if len(got.Layers) == 0 {
		t.Fatal("expected canonical Layers to be carried on NewArgs")
	}

	// [lock.network] unknown = "deny" must reject a session override to "allow".
	_, err = withPackageSettingsContext(ctx, NewArgs{
		Wall:           "process",
		Profile:        "strict",
		NetworkUnknown: "allow",
	})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "policy_locked" {
		t.Fatalf("locked override err = %v, want policy_locked", err)
	}
}

func TestWithPackageSettingsFailsOnCorruptConfigAndUnknownProfile(t *testing.T) {
	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)
	if err := os.MkdirAll(st.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(st.SettingsPath(), []byte("[sandbox\nbroken = [[\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := withPackageSettingsContext(ctx, NewArgs{Wall: "process"}); err == nil {
		t.Fatal("withPackageSettingsContext succeeded on corrupt config.toml")
	}

	// Valid config but unknown profile must return profile_not_found.
	if err := os.WriteFile(st.SettingsPath(), []byte("[sandbox]\npreset = \"build\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := withPackageSettingsContext(ctx, NewArgs{Wall: "process", Profile: "no-such-profile"})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "profile_not_found" {
		t.Fatalf("unknown profile err = %v, want profile_not_found", err)
	}
}

func TestCheckSandboxPresetUsesPresetInvalidCode(t *testing.T) {
	_, err := CheckSandboxPreset("not-a-preset")
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "preset_invalid" {
		t.Fatalf("CheckSandboxPreset err = %v, want preset_invalid", err)
	}
}

func TestResumeAndResumeSecretsFailClosedOnCorruptConfigAndBadSSHKeys(t *testing.T) {
	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)
	if err := os.MkdirAll(st.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(st.SettingsPath(), []byte("[secrets.API\nbroken = [[\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// (*Conn).Resume must fail closed when config.toml is corrupt and secrets are supplied.
	c := &Conn{
		Host:     Host{Name: "box", Trusted: true},
		Features: []string{"resume"},
	}
	if _, err := c.Resume(ctx, ResumeArgs{
		ID:      "abcd2345",
		Secrets: map[string]api.Secret{"API_KEY": api.Secret("secret")},
	}); err == nil {
		t.Fatal("Conn.Resume succeeded with corrupt config.toml instead of failing closed")
	}

	// ResumeSecrets must fail closed on corrupt default config.toml.
	sshDirs(t)
	if err := os.MkdirAll(filepath.Dir(DefaultStore().SettingsPath()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(DefaultStore().SettingsPath(), []byte("[secrets.API\nbroken = [[\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResumeSecrets(Host{Name: "box", Trusted: true, Secrets: []string{"API_KEY"}}, Session{ID: "abcd2345", Secrets: []string{"API_KEY"}}, nil); err == nil {
		t.Fatal("ResumeSecrets succeeded with corrupt config.toml")
	}

	// ResumeSecrets must return MergeSSHKeyLayers errors instead of dropping them.
	if err := os.WriteFile(DefaultStore().SettingsPath(), []byte("[sandbox]\nssh_keys = [\"good_key\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	badHost := Host{
		Name:    "box",
		Trusted: true,
		Sandbox: &HostSandbox{SSHKeys: []string{"not valid key!"}},
	}
	if _, err := ResumeSecrets(badHost, Session{ID: "abcd2345"}, nil); err == nil {
		t.Fatal("ResumeSecrets dropped MergeSSHKeyLayers error for invalid host ssh_keys")
	}

	// (*Store).ResumeSecrets must read the scoped Store's config.toml even when
	// DefaultStore's config.toml is corrupt.
	if err := os.WriteFile(DefaultStore().SettingsPath(), []byte("[broken\n= [[\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	scoped := newIsolatedTestStore(t)
	if err := os.MkdirAll(scoped.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := "[sandbox]\nssh_keys = [\"KEY_A\"]\n[secrets.KEY_A]\nkind = \"ssh-key\"\nrun = \"echo k\"\n"
	if err := os.WriteFile(scoped.SettingsPath(), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := scoped.ResumeSecrets(Host{Name: "box", Trusted: true}, Session{ID: "abcd2345", Secrets: []string{"KEY_A"}, SSHKeys: []string{"KEY_A"}}, nil)
	if err != nil || len(got) != 1 || got[0] != "KEY_A" {
		t.Fatalf("scoped.ResumeSecrets = %v (%v), want [KEY_A]", got, err)
	}

	// (*Conn).Resume must enforce c.Store's on_hosts grant rules even when
	// called with a plain context and a permissive DefaultStore.
	if err := os.WriteFile(DefaultStore().SettingsPath(), []byte("[secrets.API_KEY]\nrun = \"echo k\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	restricted := newIsolatedTestStore(t)
	if err := os.MkdirAll(restricted.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(restricted.SettingsPath(), []byte("[secrets.API_KEY]\nrun = \"echo k\"\non_hosts = [\"other\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	connWithStore := &Conn{
		Host:     Host{Name: "box", Trusted: true},
		Features: []string{"resume"},
		Store:    restricted,
	}
	_, err = connWithStore.Resume(context.Background(), ResumeArgs{
		ID:      "abcd2345",
		Secrets: map[string]api.Secret{"API_KEY": api.Secret("secret")},
	})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Kind != KindRefused {
		t.Fatalf("connWithStore.Resume err = %v, want KindRefused from c.Store on_hosts", err)
	}

	// (*Conn).SaveImage must enforce the same host trust and c.Store on_hosts
	// grant gate before sending secrets over RPC.
	saveConn := &Conn{
		Host:     Host{Name: "box", Trusted: true},
		Features: []string{api.FeatureImageSave},
		Store:    restricted,
	}
	_, err = saveConn.SaveImage(context.Background(), api.ImageSaveArgs{
		ID:      "abcd2345",
		Ref:     "devtools",
		Secrets: map[string]api.Secret{"API_KEY": api.Secret("secret")},
	})
	ue = nil
	if !errors.As(err, &ue) || ue.Code != "secret_not_here" || ue.Kind != KindRefused {
		t.Fatalf("saveConn.SaveImage(on_hosts) err = %v, want secret_not_here KindRefused", err)
	}
	untrustedSaveConn := &Conn{
		Host:     Host{Name: "box", Trusted: false},
		Features: []string{api.FeatureImageSave},
	}
	_, err = untrustedSaveConn.SaveImage(context.Background(), api.ImageSaveArgs{
		ID:      "abcd2345",
		Ref:     "devtools",
		Secrets: map[string]api.Secret{"API_KEY": api.Secret("secret")},
	})
	ue = nil
	if !errors.As(err, &ue) || ue.Code != "grant_refused" || ue.Kind != KindRefused {
		t.Fatalf("untrustedSaveConn.SaveImage err = %v, want grant_refused KindRefused", err)
	}
}
