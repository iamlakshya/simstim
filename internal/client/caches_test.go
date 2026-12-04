package client

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

func TestCacheSettingsDefaultsAndLayering(t *testing.T) {
	d := DefaultSettings()
	if d.Sandbox.KeepCaches == nil || !*d.Sandbox.KeepCaches {
		t.Fatalf("default sandbox.keep_caches = %v, want true", d.Sandbox.KeepCaches)
	}
	if len(d.Sandbox.Caches) != 0 {
		t.Fatalf("default sandbox.caches = %v, want empty", d.Sandbox.Caches)
	}

	cfgDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	dir := ConfigDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgTOML := `
[sandbox]
keep_caches = true
caches = ["!.gradle/caches", ".cache/custom"]
`
	hostsTOML := `
[[host]]
name = "box-on"
ssh = "dev@box-on"
[host.sandbox]
caches = ["!.m2/repository", ".cache/host-tool"]

[[host]]
name = "box-off"
ssh = "dev@box-off"
[host.sandbox]
keep_caches = false
`
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(cfgTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "hosts.toml"), []byte(hostsTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	s, warn := LoadSettingsChecked()
	if warn != "" {
		t.Fatalf("LoadSettingsChecked warn = %q", warn)
	}
	if s.Sandbox.KeepCaches == nil || !*s.Sandbox.KeepCaches {
		t.Fatalf("loaded keep_caches = %v, want true", s.Sandbox.KeepCaches)
	}
	hosts, err := LoadHosts()
	if err != nil {
		t.Fatalf("LoadHosts: %v", err)
	}
	if len(hosts) != 2 {
		t.Fatalf("len(hosts) = %d, want 2", len(hosts))
	}

	// Host with caches override layers on top of config.toml.
	ctx := context.Background()
	cOn := &Conn{Host: hosts[0]}
	unwalled, err := cOn.withCacheSettings(ctx, NewArgs{Wall: "none"})
	if err != nil {
		t.Fatalf("withCacheSettings(none): %v", err)
	}
	if unwalled.KeepCaches != nil || len(unwalled.Caches) != 0 {
		t.Fatalf("unwalled session got cache settings: %+v", unwalled)
	}

	walled, err := cOn.withCacheSettings(ctx, NewArgs{Wall: "process", Caches: []string{".cache/session"}})
	if err != nil {
		t.Fatalf("withCacheSettings(process): %v", err)
	}
	if walled.KeepCaches == nil || !*walled.KeepCaches {
		t.Fatalf("walled.KeepCaches = %v, want true", walled.KeepCaches)
	}
	wantRules := []string{"!.gradle/caches", ".cache/custom", "!.m2/repository", ".cache/host-tool", ".cache/session"}
	if !slices.Equal(walled.Caches, wantRules) {
		t.Fatalf("walled.Caches = %v, want %v", walled.Caches, wantRules)
	}

	// Host with keep_caches = false overrides config.toml's true.
	cOff := &Conn{Host: hosts[1]}
	walledOff, err := cOff.withCacheSettings(ctx, NewArgs{Wall: "process"})
	if err != nil {
		t.Fatalf("withCacheSettings(box-off): %v", err)
	}
	if walledOff.KeepCaches == nil || *walledOff.KeepCaches {
		t.Fatalf("walledOff.KeepCaches = %v, want false", walledOff.KeepCaches)
	}

	// Session override can turn keep_caches back on even when host turned it off.
	walledReOn, err := cOff.withCacheSettings(ctx, NewArgs{Wall: "process", KeepCaches: boolPtr(true)})
	if err != nil {
		t.Fatalf("withCacheSettings(box-off, session true): %v", err)
	}
	if walledReOn.KeepCaches == nil || !*walledReOn.KeepCaches {
		t.Fatalf("walledReOn.KeepCaches = %v, want true", walledReOn.KeepCaches)
	}

	// Executable path such as .cargo/bin fails with cache_path_invalid.
	_, err = cOn.withCacheSettings(ctx, NewArgs{Wall: "process", Caches: []string{".cargo/bin"}})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "cache_path_invalid" || ue.Kind != KindUsage {
		t.Fatalf("withCacheSettings(.cargo/bin) = %#v, want UserError{Code:cache_path_invalid, Kind:KindUsage}", err)
	}
	if ue.Hint == "" || !strings.Contains(ue.Msg, ".cargo/bin") {
		t.Errorf("unexpected error text: msg=%q hint=%q", ue.Msg, ue.Hint)
	}
}

func TestLoadSettingsKeepCachesFalsePreserved(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	dir := ConfigDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte("[sandbox]\nkeep_caches = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, warn := LoadSettingsChecked()
	if warn != "" {
		t.Fatalf("LoadSettingsChecked warn = %q", warn)
	}
	if s.Sandbox.KeepCaches == nil || *s.Sandbox.KeepCaches {
		t.Fatalf("loaded keep_caches = %v, want false", s.Sandbox.KeepCaches)
	}
}

func TestResolveSandboxSizesIdleKeepMemoryLayering(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	dir := ConfigDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgTOML := "[sandbox]\nidle_stop = \"30m\"\nidle_keep_memory = false\n"
	hostsTOML := "[[host]]\nname = \"box\"\nssh = \"dev@box\"\n[host.sandbox]\nidle_keep_memory = true\n"
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(cfgTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "hosts.toml"), []byte(hostsTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	s, warn := LoadSettingsChecked()
	if warn != "" {
		t.Fatalf("LoadSettingsChecked warn = %q", warn)
	}
	if s.Sandbox.IdleKeepMemory == nil || *s.Sandbox.IdleKeepMemory {
		t.Fatalf("config.toml idle_keep_memory = %v, want false", s.Sandbox.IdleKeepMemory)
	}
	hosts, err := LoadHosts()
	if err != nil || len(hosts) != 1 {
		t.Fatalf("LoadHosts = (%v, %v)", hosts, err)
	}
	// Without host override, config.toml false wins.
	szBase, err := ResolveSandboxSizes(s, Host{Name: "other"})
	if err != nil || szBase.IdleKeepMemory == nil || *szBase.IdleKeepMemory {
		t.Fatalf("ResolveSandboxSizes(other) = (%+v, %v), want false", szBase, err)
	}
	// With host override, host true overrides config.toml false.
	szHost, err := ResolveSandboxSizes(s, hosts[0])
	if err != nil || szHost.IdleKeepMemory == nil || !*szHost.IdleKeepMemory {
		t.Fatalf("ResolveSandboxSizes(box) = (%+v, %v), want true", szHost, err)
	}
}

func TestWithCacheSettingsAndRewindRespectContextStore(t *testing.T) {
	// Default global config enables keep_caches and allows MY_SECRET on box.
	globalDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", globalDir)
	if err := os.MkdirAll(ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	globalCfg := "[sandbox]\nkeep_caches = true\ncaches = [\".cache/global\"]\n[secrets.MY_SECRET]\ncommand = \"echo ok\"\non_hosts = [\"box\"]\n"
	if err := os.WriteFile(filepath.Join(ConfigDir(), "config.toml"), []byte(globalCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	// Isolated Store disables keep_caches and restricts MY_SECRET to another host.
	isoDir := t.TempDir()
	isoCfg := "[sandbox]\nkeep_caches = false\ncaches = [\".cache/isolated\"]\n[secrets.MY_SECRET]\ncommand = \"echo ok\"\non_hosts = [\"other-host\"]\n"
	if err := os.WriteFile(filepath.Join(isoDir, "config.toml"), []byte(isoCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	isoStore := NewStore(Roots{ConfigDir: isoDir, StateDir: t.TempDir(), CacheDir: t.TempDir()})
	ctx := WithStore(context.Background(), isoStore)

	c := &Conn{Host: Host{Name: "box"}, Features: []string{api.FeatureRewind}}
	got, err := c.withCacheSettings(ctx, NewArgs{Wall: "process"})
	if err != nil {
		t.Fatalf("withCacheSettings(isoStore): %v", err)
	}
	if got.KeepCaches == nil || *got.KeepCaches {
		t.Fatalf("withCacheSettings used global store keep_caches=%v, want false from isolated Store", got.KeepCaches)
	}
	if !slices.Equal(got.Caches, []string{".cache/isolated"}) {
		t.Fatalf("withCacheSettings caches = %v, want [.cache/isolated]", got.Caches)
	}

	// Rewind checks secret grant against isoStore (which refuses box), never global store.
	_, err = c.Rewind(ctx, api.RewindArgs{
		ID:      "sess1",
		Name:    "cp1",
		Secrets: map[string]api.Secret{"MY_SECRET": api.Secret("v")},
	})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "secret_not_here" {
		t.Fatalf("Rewind(isoStore) = %v, want secret_not_here from isolated Store", err)
	}

	// Broken config.toml in Store fails strictly rather than falling back silently.
	brokenDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(brokenDir, "config.toml"), []byte("[sandbox\nbroken"), 0o600); err != nil {
		t.Fatal(err)
	}
	brokenCtx := WithStore(context.Background(), NewStore(Roots{ConfigDir: brokenDir, StateDir: t.TempDir(), CacheDir: t.TempDir()}))
	if _, err := c.withCacheSettings(brokenCtx, NewArgs{Wall: "process"}); err == nil {
		t.Fatal("withCacheSettings ignored broken config.toml")
	}
	if _, err := c.Rewind(brokenCtx, api.RewindArgs{ID: "sess1", Name: "cp1", Secrets: map[string]api.Secret{"MY_SECRET": api.Secret("v")}}); err == nil {
		t.Fatal("Rewind ignored broken config.toml")
	}
}

func TestWithCacheSettingsRespectsPreparedLayersAndPreservesRemovals(t *testing.T) {
	cfgDir := t.TempDir()
	cfgTOML := "[sandbox]\nkeep_caches = true\ncaches = [\".cache/custom\"]\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(cfgTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	st := NewStore(Roots{ConfigDir: cfgDir, StateDir: t.TempDir(), CacheDir: t.TempDir()})
	ctx := WithStore(context.Background(), st)

	c := &Conn{Host: Host{
		Name:    "box",
		Sandbox: &HostSandbox{Caches: []string{".cache/host-extra"}},
	}}

	layers := []api.Layer{
		{
			Kind:    api.LayerAll,
			Sandbox: &api.LayerSandbox{KeepCaches: boolPtr(true), Caches: []string{".cache/custom"}},
		},
		{
			Kind:    api.LayerHost,
			Name:    "box",
			Sandbox: &api.LayerSandbox{Caches: []string{".cache/host-extra"}},
		},
		{
			Kind:    api.LayerRepoFile,
			Name:    "repo-file",
			Sandbox: &api.LayerSandbox{KeepCaches: boolPtr(false), Caches: []string{".cache/rogue-repo-file"}},
		},
		{
			Kind: api.LayerProfile,
			Name: "strict",
			Sandbox: &api.LayerSandbox{
				Caches: []string{"!.cache/custom", "!.cache/host-extra", "!.gradle/caches", ".cache/api"},
			},
		},
	}
	pol, err := grant.Merge(layers, grant.MergeOptions{})
	if err != nil {
		t.Fatalf("grant.Merge: %v", err)
	}
	got, err := c.withCacheSettings(ctx, NewArgs{
		Wall:       "process",
		Layers:     layers,
		KeepCaches: pol.Sandbox.KeepCaches,
		Caches:     pol.Sandbox.Caches,
	})
	if err != nil {
		t.Fatalf("withCacheSettings(prepared layers): %v", err)
	}
	if got.KeepCaches == nil || !*got.KeepCaches {
		t.Fatalf("got.KeepCaches = %v, want true", got.KeepCaches)
	}
	want := []string{"!.gradle/caches", ".cache/api"}
	if !slices.Equal(got.Caches, want) {
		t.Fatalf("got.Caches = %v, want %v", got.Caches, want)
	}
	resolved, err := sandbox.ResolveCaches(*got.KeepCaches, got.Caches)
	if err != nil {
		t.Fatalf("sandbox.ResolveCaches: %v", err)
	}
	if slices.Contains(resolved, ".cache/custom") || slices.Contains(resolved, ".cache/host-extra") || slices.Contains(resolved, ".gradle/caches") || slices.Contains(resolved, ".cache/rogue-repo-file") {
		t.Fatalf("resolved caches unexpectedly retained removed or repo-file entries: %v", resolved)
	}
	if !slices.Contains(resolved, ".cache/api") {
		t.Fatalf("resolved caches missing .cache/api: %v", resolved)
	}

	// Re-adding a previously dropped built-in cache restores it cleanly.
	layersReAdd := append(slices.Clone(layers), api.Layer{
		Kind:    api.LayerSession,
		Sandbox: &api.LayerSandbox{Caches: []string{".gradle/caches"}},
	})
	gotReAdd, err := c.withCacheSettings(ctx, NewArgs{Wall: "process", Layers: layersReAdd})
	if err != nil {
		t.Fatalf("withCacheSettings(re-add): %v", err)
	}
	if !slices.Equal(gotReAdd.Caches, []string{".cache/api"}) {
		t.Fatalf("gotReAdd.Caches = %v, want [.cache/api]", gotReAdd.Caches)
	}

	// Invalid cache rules in layers fail closed even when keep_caches is false.
	badLayers := []api.Layer{{
		Kind:    api.LayerAll,
		Sandbox: &api.LayerSandbox{KeepCaches: boolPtr(false), Caches: []string{".cargo/bin"}},
	}}
	_, err = c.withCacheSettings(ctx, NewArgs{Wall: "process", Layers: badLayers})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "cache_path_invalid" {
		t.Fatalf("withCacheSettings(bad layer) = %#v, want cache_path_invalid", err)
	}
}
