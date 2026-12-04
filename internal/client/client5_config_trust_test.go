package client

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestRequireSecretsAndSSHKeysFailClosedOnBrokenConfigAndRespectStore(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	brokenDir := t.TempDir()
	brokenStore := NewStore(Roots{ConfigDir: brokenDir, StateDir: t.TempDir(), CacheDir: t.TempDir()})
	if err := os.WriteFile(brokenStore.SettingsPath(), []byte("[secrets\nbroken = \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &Conn{
		Host:     Host{Name: "box", Trusted: true},
		Features: []string{"secrets", api.FeatureSSHKey, api.FeatureSeed, api.FeatureRewind, api.FeatureFork},
		Store:    brokenStore,
	}
	ctx := WithStore(context.Background(), brokenStore)

	assertBadConfig := func(label string, err error) {
		t.Helper()
		var ue *UserError
		if !errors.As(err, &ue) || ue.Kind != KindUsage || ue.Code != "bad_config" {
			t.Fatalf("%s = %#v, want KindUsage bad_config", label, err)
		}
	}
	assertBadConfig("RequireSecrets", c.RequireSecrets(NewArgs{Secrets: map[string]api.Secret{"A": "x"}}))
	assertBadConfig("RequireSSHKeys", c.RequireSSHKeys(NewArgs{SSHKeys: []string{"DEPLOY_KEY"}}))
	_, err := c.StartDeferred(ctx, api.SessionStartArgs{ID: "abcd2345", Secrets: map[string]api.Secret{"A": "x"}})
	assertBadConfig("StartDeferred", err)
	_, err = c.Rewind(ctx, api.RewindArgs{ID: "abcd2345", Secrets: map[string]api.Secret{"A": "x"}})
	assertBadConfig("Rewind", err)
	_, err = c.Fork(ctx, ForkArgs{ID: "abcd2345", Secrets: map[string]api.Secret{"A": "x"}})
	assertBadConfig("Fork", err)
	_, err = EnsureRuntime(ctx, c, EnsureRuntimeOptions{})
	assertBadConfig("EnsureRuntime", err)

	// Scoped store on_hosts enforcement must apply even when default XDG config is empty.
	scopedDir := t.TempDir()
	scopedStore := NewStore(Roots{ConfigDir: scopedDir, StateDir: t.TempDir(), CacheDir: t.TempDir()})
	cfgTOML := `
[secrets.A]
run = "printf 'val'"
on_hosts = ["other"]

[secrets.DEPLOY_KEY]
run = "printf 'key'"
kind = "ssh-key"
on_hosts = ["other"]
`
	if err := os.WriteFile(scopedStore.SettingsPath(), []byte(cfgTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	cScoped := &Conn{
		Host:     Host{Name: "box", Trusted: true},
		Features: []string{"secrets", api.FeatureSSHKey},
		Store:    scopedStore,
	}
	for label, err := range map[string]error{
		"RequireSecrets": cScoped.RequireSecrets(NewArgs{Secrets: map[string]api.Secret{"A": "x"}}),
		"RequireSSHKeys": cScoped.RequireSSHKeys(NewArgs{SSHKeys: []string{"DEPLOY_KEY"}}),
	} {
		var ue *UserError
		if !errors.As(err, &ue) || ue.Code != "secret_not_here" {
			t.Fatalf("%s scoped on_hosts = %#v, want secret_not_here", label, err)
		}
	}

	// FetchSecrets missing-secret hint must cite the context Store's config path.
	_, err = FetchSecrets(WithStore(context.Background(), scopedStore), Settings{}, []string{"NOPE"}, false)
	var ue *UserError
	if !errors.As(err, &ue) || !strings.Contains(ue.Hint, scopedStore.SettingsPath()) {
		t.Fatalf("FetchSecrets missing hint = %#v, want path %q", err, scopedStore.SettingsPath())
	}

	// Helper-too-old hints must shell-quote unusual host names.
	weirdHost := Host{Name: "my box", Trusted: true}
	cfgAllow := `
[secrets.DEPLOY_KEY]
run = "printf 'key'"
kind = "ssh-key"
on_hosts = ["my box"]
`
	if err := os.WriteFile(scopedStore.SettingsPath(), []byte(cfgAllow), 0o600); err != nil {
		t.Fatal(err)
	}
	cOld := &Conn{Host: weirdHost, Store: scopedStore}
	for label, err := range map[string]error{
		"RequireSecrets": cOld.RequireSecrets(NewArgs{Secrets: map[string]api.Secret{"A": "x"}}),
		"RequireSSHKeys": cOld.RequireSSHKeys(NewArgs{SSHKeys: []string{"DEPLOY_KEY"}}),
	} {
		var hue *UserError
		if !errors.As(err, &hue) || !strings.Contains(hue.Hint, ShellQuote(weirdHost.Name)) {
			t.Fatalf("%s old-helper hint = %#v, want quoted %s", label, err, ShellQuote(weirdHost.Name))
		}
	}
}

func TestFetchSecretsCallerCancelDistinctFromTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses sh")
	}
	var s Settings
	s.Secrets = map[string]any{
		"SLOW": "sleep 10",
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancel()
	}()
	_, err := FetchSecrets(ctx, s, []string{"SLOW"}, false)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("FetchSecrets cancel err = %#v, want wrapping context.Canceled", err)
	}
	var ue *UserError
	if !errors.As(err, &ue) || ue.Kind != KindCancelled || ue.Code != "cancelled" {
		t.Fatalf("FetchSecrets cancel UserError = %#v, want KindCancelled/cancelled", err)
	}
}

func TestGatewaySecretNamesRespectsOnHostsForRegularHosts(t *testing.T) {
	t.Parallel()
	s := Settings{
		Secrets: map[string]any{
			"ANTHROPIC_API_KEY": map[string]any{
				"run":      "printf 'k1'",
				"on_hosts": []any{"prod"},
			},
			"CLAUDE_CODE_OAUTH_TOKEN": map[string]any{
				"run":      "printf 'k2'",
				"on_hosts": []any{"dev"},
			},
		},
	}
	gotDev := GatewaySecretNames(s, Host{Name: "dev", Trusted: true}, "claude", api.LevelGVisor, nil, nil)
	if !reflect.DeepEqual(gotDev, []string{"CLAUDE_CODE_OAUTH_TOKEN"}) {
		t.Fatalf("GatewaySecretNames(dev) = %v, want [CLAUDE_CODE_OAUTH_TOKEN]", gotDev)
	}
	gotOther := GatewaySecretNames(s, Host{Name: "other", Trusted: true}, "claude", api.LevelGVisor, nil, nil)
	if len(gotOther) != 0 {
		t.Fatalf("GatewaySecretNames(other) = %v, want empty", gotOther)
	}
	// Placement dry-run with empty Host{} still sees candidate secrets.
	gotDry := GatewaySecretNames(s, Host{}, "claude", api.LevelGVisor, nil, nil)
	if !reflect.DeepEqual(gotDry, []string{"ANTHROPIC_API_KEY"}) {
		t.Fatalf("GatewaySecretNames(empty host) = %v, want [ANTHROPIC_API_KEY]", gotDry)
	}
}

func TestLoadSettingsCheckedPreservesNonTooLargeConfigReadError(t *testing.T) {
	dir := t.TempDir()
	st := NewStore(Roots{ConfigDir: dir})
	if err := os.Mkdir(st.SettingsPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	_, warn := st.LoadSettingsChecked()
	if !strings.Contains(warn, "not a regular file") {
		t.Fatalf("LoadSettingsChecked directory warning = %q, want 'not a regular file'", warn)
	}
}

func TestTrustStoresRespectContextStoreSizeCapRotationCapAndLoadWait(t *testing.T) {
	defaultState := t.TempDir()
	t.Setenv("XDG_STATE_HOME", defaultState)
	scopedState := t.TempDir()
	scoped := NewStore(Roots{StateDir: scopedState})
	ctx := WithStore(context.Background(), scoped)

	if _, err := RememberSetupContext(ctx, "box", "/repo/a", true, "hash-a"); err != nil {
		t.Fatalf("RememberSetupContext: %v", err)
	}
	if _, err := RememberGrantsContext(ctx, "box", "/repo/a", "ghash", map[string]bool{"net": true}); err != nil {
		t.Fatalf("RememberGrantsContext: %v", err)
	}
	if got := scoped.LoadSetupAnswers("box"); got.Hashes["/repo/a"] != "hash-a" {
		t.Fatalf("scoped setup answers = %+v", got)
	}
	if got := scoped.LoadGrantAnswers("box"); got.Records["/repo/a"].Hash != "ghash" {
		t.Fatalf("scoped grant answers = %+v", got)
	}
	if got := DefaultStore().LoadSetupAnswers("box"); len(got.Hashes) != 0 {
		t.Fatalf("DefaultStore leaked setup answers: %+v", got)
	}
	if got := DefaultStore().LoadGrantAnswers("box"); len(got.Records) != 0 {
		t.Fatalf("DefaultStore leaked grant answers: %+v", got)
	}

	// Oversized trust stores fail closed without rotating or overwriting.
	bigStore := NewStore(Roots{StateDir: t.TempDir()})
	oversized := make([]byte, maxTrustFileBytes+16)
	for i := range oversized {
		oversized[i] = ' '
	}
	if err := os.WriteFile(bigStore.trustPath(), oversized, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bigStore.grantTrustPath(), oversized, 0o600); err != nil {
		t.Fatal(err)
	}
	if ans := bigStore.LoadSetupAnswers("box"); ans.Warning == nil || len(ans.Trusted) != 0 {
		t.Fatalf("oversized setup-trust = %+v, want warning and empty answers", ans)
	}
	if ans := bigStore.LoadGrantAnswers("box"); ans.Warning == nil || len(ans.Records) != 0 {
		t.Fatalf("oversized grant-trust = %+v, want warning and empty answers", ans)
	}

	// rotateCorruptFileContext stops at maxCorruptBackups.
	rotDir := t.TempDir()
	target := filepath.Join(rotDir, "setup-trust.json")
	if err := os.WriteFile(target, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := range maxCorruptBackups {
		name := target + ".bad"
		if i > 0 {
			name += "." + strconv.Itoa(i)
		}
		if err := os.WriteFile(name, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, moveErr, stopErr := rotateCorruptFileContext(context.Background(), target, os.Rename)
	if stopErr != nil || moveErr == nil || !strings.Contains(moveErr.Error(), "too many corrupt backups") {
		t.Fatalf("rotateCorruptFileContext at cap = (%v, %v), want too-many-backups error", moveErr, stopErr)
	}

	// LoadSetupAnswers / LoadGrantAnswers fail closed when process mutex is busy past wait.
	oldSetupWait, oldGrantWait := trustWait, grantTrustWait
	trustWait = 20 * time.Millisecond
	grantTrustWait = 20 * time.Millisecond
	t.Cleanup(func() {
		trustWait = oldSetupWait
		grantTrustWait = oldGrantWait
	})

	releaseSetupMu, err := acquirePathMutexContext(context.Background(), scoped.trustPath(), time.Now().Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	ansSetup := scoped.LoadSetupAnswers("box")
	releaseSetupMu()
	if ansSetup.Warning == nil || ansSetup.Warning.Code != "trust_lock" || len(ansSetup.Trusted) != 0 {
		t.Fatalf("busy LoadSetupAnswers = %+v, want trust_lock warning", ansSetup)
	}

	releaseGrantMu, err := acquirePathMutexContext(context.Background(), scoped.grantTrustPath(), time.Now().Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	ansGrant := scoped.LoadGrantAnswers("box")
	releaseGrantMu()
	if ansGrant.Warning == nil || ansGrant.Warning.Code != "grant_trust_lock" || len(ansGrant.Records) != 0 {
		t.Fatalf("busy LoadGrantAnswers = %+v, want grant_trust_lock warning", ansGrant)
	}
}

func TestStoreRememberSessionsAndBoundedCacheRead(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())

	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	stateDir := t.TempDir()
	st := NewStore(Roots{
		StateDir: stateDir,
		Now:      func() time.Time { return baseNow },
	})

	// Create a stale temp file older than staleTemp relative to st's clock.
	staleFile := filepath.Join(stateDir, "launcher.json.old.tmp")
	if err := os.WriteFile(staleFile, []byte("tmp"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldMod := baseNow.Add(-2 * time.Hour)
	if err := os.Chtimes(staleFile, oldMod, oldMod); err != nil {
		t.Fatal(err)
	}

	st.RememberSessions(map[string][]Session{"box": {{ID: "s1", Name: "api"}}})
	got := st.LoadSessionCache()
	if len(got.Sessions["box"]) != 1 || !got.Seen["box"].Equal(baseNow) {
		t.Fatalf("scoped LoadSessionCache = %+v, want box/s1 at %v", got, baseNow)
	}
	if _, err := os.Stat(staleFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale temp file not removed using store clock: err=%v", err)
	}
	if def := DefaultStore().LoadSessionCache(); len(def.Sessions) != 0 {
		t.Fatalf("DefaultStore leaked scoped RememberSessions: %+v", def)
	}

	// Oversized last.json is ignored cleanly.
	bigLast := make([]byte, maxLastSessionBytes+16)
	for i := range bigLast {
		bigLast[i] = ' '
	}
	if err := os.WriteFile(filepath.Join(stateDir, "last.json"), bigLast, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.LoadLast(); ok {
		t.Fatal("oversized last.json should be ignored")
	}
}

func TestApplySettingsDefaultsMatchesDefaultSettings(t *testing.T) {
	t.Parallel()
	want := DefaultSettings()

	var zero Settings
	applySettingsDefaults(&zero, want)
	if !reflect.DeepEqual(zero, want) {
		t.Fatalf("applySettingsDefaults(&Settings{}, DefaultSettings()) != DefaultSettings():\n got: %+v\nwant: %+v", zero, want)
	}

	st := newIsolatedTestStore(t)
	strictMissing, err := st.LoadSettingsStrict()
	if err != nil {
		t.Fatalf("LoadSettingsStrict(missing): %v", err)
	}
	if !reflect.DeepEqual(strictMissing, want) {
		t.Fatalf("LoadSettingsStrict(missing) != DefaultSettings():\n got: %+v\nwant: %+v", strictMissing, want)
	}

	if err := os.MkdirAll(st.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(st.SettingsPath(), []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	strictEmpty, err := st.LoadSettingsStrict()
	if err != nil {
		t.Fatalf("LoadSettingsStrict(empty): %v", err)
	}
	if !reflect.DeepEqual(strictEmpty, want) {
		t.Fatalf("LoadSettingsStrict(empty) != DefaultSettings():\n got: %+v\nwant: %+v", strictEmpty, want)
	}
	checkedEmpty, warn := st.LoadSettingsChecked()
	if warn != "" || !reflect.DeepEqual(checkedEmpty, want) {
		t.Fatalf("LoadSettingsChecked(empty) = (%+v, %q), want DefaultSettings", checkedEmpty, warn)
	}

	// Explicit zero/true values must be preserved rather than overwritten by defaults.
	explicit := "[sandbox]\nwall = \"gvisor\"\ncheckpoints = 0\nsudo = true\ndocker = true\npush = true\nmirror_private = \"allow\"\n"
	if err := os.WriteFile(st.SettingsPath(), []byte(explicit), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := st.LoadSettingsStrict()
	if err != nil {
		t.Fatalf("LoadSettingsStrict(explicit): %v", err)
	}
	if got.Sandbox.Wall != "gvisor" || got.Sandbox.MirrorPrivate != "allow" ||
		got.Sandbox.Checkpoints == nil || *got.Sandbox.Checkpoints != 0 ||
		got.Sandbox.Sudo == nil || !*got.Sandbox.Sudo ||
		got.Sandbox.Docker == nil || !*got.Sandbox.Docker ||
		got.Sandbox.Push == nil || !*got.Sandbox.Push {
		t.Fatalf("explicit settings overwritten by defaults: %+v", got.Sandbox)
	}
}

func TestRememberSetupRejectsOversizedWriteAndStoresDoNotBlockEachOther(t *testing.T) {
	// 1. Pre-write maxTrustFileBytes check preserves existing setup-trust.json.
	oldMax := maxTrustFileBytes
	maxTrustFileBytes = 256
	t.Cleanup(func() { maxTrustFileBytes = oldMax })

	st := newIsolatedTestStore(t)
	if warn, err := st.RememberSetup("box", "/repo/one", true, "hash1"); warn != nil || err != nil {
		t.Fatalf("initial RememberSetup: warn=%v err=%v", warn, err)
	}
	before, err := os.ReadFile(st.trustPath())
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.RememberSetup("box", "/repo/"+strings.Repeat("x", 220), true, "hash2")
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "trust_file" {
		t.Fatalf("oversized RememberSetup err = %v, want trust_file UserError", err)
	}
	after, err := os.ReadFile(st.trustPath())
	if err != nil || string(after) != string(before) {
		t.Fatalf("oversized RememberSetup modified setup-trust.json: err=%v", err)
	}
	got := st.LoadSetupAnswers("box")
	if got.Warning != nil || got.Hashes["/repo/one"] != "hash1" {
		t.Fatalf("LoadSetupAnswers after rejected oversized write = %+v", got)
	}

	// 2. Two independent Stores do not block each other when Store A's file lock is held.
	maxTrustFileBytes = oldMax
	oldWait := trustWait
	trustWait = 400 * time.Millisecond
	t.Cleanup(func() { trustWait = oldWait })

	stA := newIsolatedTestStore(t)
	stB := newIsolatedTestStore(t)
	if err := os.MkdirAll(stA.StateDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	unlockA, err := lockPath(stA.trustPath()+".lock", time.Second, true)
	if err != nil {
		t.Fatal(err)
	}
	defer unlockA()

	ctxA, cancelA := context.WithCancel(context.Background())
	defer cancelA()
	obsA := &observedTrustWaitContext{Context: ctxA, observed: make(chan struct{})}
	doneA := make(chan error, 1)
	go func() {
		_, rerr := stA.RememberSetupContext(obsA, "box", "/a", true, "ha")
		doneA <- rerr
	}()
	waitForTrustCancellationWait(t, obsA.observed)

	ctxB, cancelB := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancelB()
	if warn, err := stB.RememberSetupContext(ctxB, "box", "/b", true, "hb"); warn != nil || err != nil {
		t.Fatalf("unrelated Store B blocked by Store A: warn=%v err=%v", warn, err)
	}
	if ansB := stB.LoadSetupAnswers("box"); ansB.Warning != nil || ansB.Hashes["/b"] != "hb" {
		t.Fatalf("unrelated Store B LoadSetupAnswers = %+v", ansB)
	}
	cancelA()
	<-doneA
}
