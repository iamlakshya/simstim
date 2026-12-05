package client

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func newTestStore(t *testing.T, lookup func(string) (string, bool)) *Store {
	t.Helper()
	root := t.TempDir()
	return NewStore(Roots{
		ConfigDir:  filepath.Join(root, "config"),
		CacheDir:   filepath.Join(root, "cache"),
		StateDir:   filepath.Join(root, "state"),
		HomeDir:    filepath.Join(root, "home"),
		RuntimeDir: filepath.Join(root, "run"),
		LookupEnv:  lookup,
	})
}

func TestStoreExplicitRootsIgnoreProcessEnv(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv(DefaultHostEnv(), "process-env-host")

	s := newTestStore(t, nil)
	ctx := context.Background()

	if err := s.SaveHost(ctx, Host{Name: "alpha", SSH: "alpha.example"}); err != nil {
		t.Fatalf("SaveHost: %v", err)
	}
	if err := s.SaveDefaultHost(ctx, "alpha"); err != nil {
		t.Fatalf("SaveDefaultHost: %v", err)
	}

	// Process env default must not leak into an explicit Store with nil LookupEnv.
	val, src, err := s.EffectiveDefaultHost()
	if err != nil {
		t.Fatalf("EffectiveDefaultHost: %v", err)
	}
	if val != "alpha" || src != "config" {
		t.Fatalf("EffectiveDefaultHost = (%q, %q), want (alpha, config)", val, src)
	}

	// DefaultStore (backed by process env) must not see Store s's hosts.
	if hosts, err := LoadHosts(); err != nil || len(hosts) != 0 {
		t.Fatalf("DefaultStore hosts = %v, %v; want empty", hosts, err)
	}

	// AbbrevPath uses s.HomeDir, not os.UserHomeDir.
	got := s.AbbrevPath(filepath.Join(s.HomeDir(), "work", "repo"))
	if got != "~/work/repo" {
		t.Fatalf("AbbrevPath = %q, want ~/work/repo", got)
	}
}

func TestStoreRootsFromEnv(t *testing.T) {
	base := t.TempDir()
	wantCfg := filepath.Join(base, "cfg")
	wantCache := filepath.Join(base, "cache")
	wantState := filepath.Join(base, "state")
	wantRun := filepath.Join(base, "run")
	wantHome := filepath.Join(base, "home")
	env := map[string]string{
		"XDG_CONFIG_HOME": wantCfg,
		"XDG_CACHE_HOME":  wantCache,
		"XDG_STATE_HOME":  wantState,
		"XDG_RUNTIME_DIR": wantRun,
		DefaultHostEnv():  "env-box",
	}
	s := StoreFromEnv(func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}, wantHome)

	if filepath.Dir(s.ConfigDir()) != wantCfg || filepath.Dir(s.CacheDir()) != wantCache || filepath.Dir(s.StateDir()) != wantState || filepath.Dir(s.RuntimeDir()) != wantRun {
		t.Fatalf("unexpected resolved roots: %+v", s.Roots())
	}
	if v := s.Getenv(DefaultHostEnv()); v != "env-box" {
		t.Fatalf("Getenv(%s) = %q, want env-box", DefaultHostEnv(), v)
	}
}

func TestTwoStoresRunConcurrentlyWithoutInterference(t *testing.T) {
	t.Parallel()
	s1 := newTestStore(t, nil)
	s2 := newTestStore(t, func(k string) (string, bool) {
		if k == DefaultHostEnv() {
			return "beta", true
		}
		return "", false
	})

	ctx := context.Background()
	var wg sync.WaitGroup
	wg.Add(2)
	var err1, err2 error

	go func() {
		defer wg.Done()
		if err := s1.SaveHostLocked(ctx, Host{Name: "alpha", SSH: "a.example"}, "test"); err != nil {
			err1 = err
			return
		}
		if err := os.MkdirAll(s1.ConfigDir(), 0o700); err != nil {
			err1 = err
			return
		}
		if err := os.WriteFile(s1.SettingsPath(), []byte("[sessions]\npull = \"auto\"\n"), 0o600); err != nil {
			err1 = err
			return
		}
		if err := s1.SaveRemovalRecord(RemovalRecord{Host: "alpha", UpdatedAt: time.Now().UTC()}); err != nil {
			err1 = err
			return
		}
		if _, err := s1.RemoveHost(ctx, "alpha", "test rm"); err != nil {
			err1 = err
			return
		}
	}()

	go func() {
		defer wg.Done()
		if err := s2.SaveHostLocked(ctx, Host{Name: "beta", SSH: "b.example"}, "test"); err != nil {
			err2 = err
			return
		}
		if err := s2.SaveHost(ctx, Host{Name: "gamma", SSH: "g.example"}); err != nil {
			err2 = err
			return
		}
		res, err := s2.ResolveHost(ResolveHostOptions{})
		if err != nil {
			err2 = err
			return
		}
		if res.Host.Name != "beta" || res.Source != "env" {
			err2 = errors.New("unexpected resolved host: " + res.Host.Name + "/" + res.Source)
			return
		}
	}()

	wg.Wait()
	if err1 != nil {
		t.Fatalf("store 1: %v", err1)
	}
	if err2 != nil {
		t.Fatalf("store 2: %v", err2)
	}

	hosts1, err := s1.LoadHosts()
	if err != nil || len(hosts1) != 0 {
		t.Fatalf("store 1 hosts = %v, %v; want empty", hosts1, err)
	}
	if _, ok, err := s1.LoadRemovalRecord("alpha"); err != nil || ok {
		t.Fatalf("store 1 removal record still exists: ok=%v err=%v", ok, err)
	}
	if st1, warn := s1.LoadSettingsChecked(); warn != "" || st1.Sessions.Pull != "auto" {
		t.Fatalf("store 1 settings.sessions.pull = %q (warn=%q), want auto", st1.Sessions.Pull, warn)
	}
	hosts2, err := s2.LoadHosts()
	if err != nil || len(hosts2) != 2 {
		t.Fatalf("store 2 hosts = %v, %v; want 2", hosts2, err)
	}
	if st2, warn := s2.LoadSettingsChecked(); warn != "" || st2.Sessions.Pull != "ask" {
		t.Fatalf("store 2 settings.sessions.pull = %q (warn=%q), want default ask", st2.Sessions.Pull, warn)
	}
}

func TestOpenMachineContextUsesInjectedOpenerWithoutGlobalRegistry(t *testing.T) {
	t.Parallel()
	wantErr := errors.New("opened-by-context")
	ctx := WithMachineOpener(context.Background(), func(h Host) (Lifecycle, error) {
		if h.Machine != nil && h.Machine.Provider == "scoped-only" {
			return nil, wantErr
		}
		return nil, &UserError{Msg: "unknown", Hint: "try", Code: "unknown_provider"}
	})
	h := Host{Name: "box", Machine: &Machine{Provider: "scoped-only", ID: "id-1"}}
	if _, err := OpenMachineContext(ctx, h); !errors.Is(err, wantErr) {
		t.Fatalf("OpenMachineContext = %v, want %v", err, wantErr)
	}
	// Legacy global registry must remain untouched.
	if _, err := OpenMachine(h); err == nil {
		t.Fatal("OpenMachine unexpectedly found scoped-only provider in global registry")
	}
}

func writeStorePin(t *testing.T, s *Store, host string, key ssh.PublicKey) string {
	t.Helper()
	p, err := s.PinPath(host)
	if err != nil {
		t.Fatalf("PinPath(%q): %v", host, err)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	line := knownhosts.Line([]string{HostKeyAlias(host)}, key) + "\n"
	if err := os.WriteFile(p, []byte(line), 0o600); err != nil {
		t.Fatalf("WriteFile(%s): %v", p, err)
	}
	return p
}

func TestStoreRootsFromEnvIgnoresProcessEnv(t *testing.T) {
	procRun := filepath.Join(t.TempDir(), "proc-runtime")
	procTmp := filepath.Join(t.TempDir(), "proc-tmp")
	t.Setenv("XDG_RUNTIME_DIR", procRun)
	t.Setenv("TMPDIR", procTmp)
	t.Setenv("TMP", procTmp)
	t.Setenv("TEMP", procTmp)

	emptyLookup := func(string) (string, bool) { return "", false }
	for name, fn := range map[string]func(string) (string, bool){
		"nil":   nil,
		"empty": emptyLookup,
	} {
		roots := RootsFromEnv(fn, "/tmp/home")
		if strings.Contains(roots.RuntimeDir, procRun) || strings.Contains(roots.RuntimeDir, procTmp) {
			t.Fatalf("%s lookup leaked process env into RuntimeDir = %q", name, roots.RuntimeDir)
		}
		if runtime.GOOS != "windows" && !strings.HasPrefix(roots.RuntimeDir, "/tmp/") {
			t.Fatalf("%s lookup RuntimeDir = %q, want fallback under /tmp", name, roots.RuntimeDir)
		}
	}

	customTmp := filepath.Join(t.TempDir(), "custom-tmp")
	roots := RootsFromEnv(func(k string) (string, bool) {
		if k == "TMPDIR" || k == "TMP" {
			return customTmp, true
		}
		return "", false
	}, "/tmp/home")
	if filepath.Dir(roots.RuntimeDir) != customTmp {
		t.Fatalf("custom TMP lookup RuntimeDir = %q, want under %q", roots.RuntimeDir, customTmp)
	}
}

func TestSSHScopedStorePinsAndHomeDir(t *testing.T) {
	sshDirs(t)
	globalHome := t.TempDir()
	t.Setenv("HOME", globalHome)
	t.Setenv("USERPROFILE", globalHome)
	if err := os.MkdirAll(filepath.Join(globalHome, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(globalHome, ".ssh", "config"), []byte("Host global-only\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	sigGlobal := genEd25519Signer(t)
	sigScoped := genEd25519Signer(t)
	sigOther := genEd25519Signer(t)
	fpGlobal := ssh.FingerprintSHA256(sigGlobal.PublicKey())
	fpScoped := ssh.FingerprintSHA256(sigScoped.PublicKey())
	fpOther := ssh.FingerprintSHA256(sigOther.PublicKey())

	// Pin host "box" in the process-global DefaultStore.
	globalPin := writeStorePin(t, DefaultStore(), "box", sigGlobal.PublicKey())

	s := newTestStore(t, nil)
	if err := os.MkdirAll(filepath.Join(s.HomeDir(), ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	scopedUserCfg := filepath.Join(s.HomeDir(), ".ssh", "config")
	if err := os.WriteFile(scopedUserCfg, []byte("Host scoped-only\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	scopedCustomCfg := filepath.Join(s.HomeDir(), "custom", "ssh_config")
	if err := os.MkdirAll(filepath.Dir(scopedCustomCfg), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scopedCustomCfg, []byte("Host custom-only\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	h := Host{Name: "box", SSH: "dev@box", SSHConfig: "~/custom/ssh_config"}
	sshClient := &SSH{Host: h, Store: s}

	// Before s pins "box", s must ignore DefaultStore's pin.
	args, err := sshClient.args(false)
	if err != nil {
		t.Fatalf("args (unpinned in scoped store): %v", err)
	}
	for _, a := range args {
		if strings.HasPrefix(a, "UserKnownHostsFile=") {
			t.Fatalf("scoped SSH leaked global pin %s into args: %q", globalPin, args)
		}
	}
	stderr := "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n" +
		"@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n" +
		"The fingerprint for the ED25519 key sent by the remote host is\n" +
		fpOther + ".\nHost key verification failed.\n"
	if ke := s.hostKeyChangedError(h, stderr); ke != nil {
		t.Fatalf("hostKeyChangedError on unpinned scoped store = %+v, want nil", ke)
	}

	// Generated wrapper and DefaultSSHConfig must use s.HomeDir, never globalHome.
	wrapperBytes, err := os.ReadFile(s.WrapperConfigPath(h))
	if err != nil {
		t.Fatalf("read scoped wrapper: %v", err)
	}
	wrapper := string(wrapperBytes)
	if !strings.Contains(wrapper, fmt.Sprintf("Include %q\n", scopedCustomCfg)) ||
		!strings.Contains(wrapper, fmt.Sprintf("Include %q\n", scopedUserCfg)) {
		t.Fatalf("scoped wrapper missing scoped includes:\n%s", wrapper)
	}
	if strings.Contains(wrapper, globalHome) {
		t.Fatalf("scoped wrapper leaked process HOME %s:\n%s", globalHome, wrapper)
	}
	defPath, err := s.DefaultSSHConfig()
	if err != nil {
		t.Fatalf("s.DefaultSSHConfig: %v", err)
	}
	defBytes, err := os.ReadFile(defPath)
	if err != nil {
		t.Fatalf("read scoped default ssh config: %v", err)
	}
	if !strings.Contains(string(defBytes), fmt.Sprintf("Include %q\n", scopedUserCfg)) ||
		strings.Contains(string(defBytes), globalHome) {
		t.Fatalf("scoped DefaultSSHConfig leaked process HOME:\n%s", defBytes)
	}

	// Now pin "box" in s with a distinct key and verify args, sshError, ConfigValues and VerboseLog.
	scopedPin := writeStorePin(t, s, "box", sigScoped.PublicKey())
	args, err = sshClient.args(false)
	if err != nil {
		t.Fatalf("args (pinned in scoped store): %v", err)
	}
	wantPinOpt := "UserKnownHostsFile=" + quoteSSHPath(scopedPin)
	if !slices.Contains(args, wantPinOpt) {
		t.Fatalf("scoped args = %q, want %q", args, wantPinOpt)
	}
	ke := s.hostKeyChangedError(h, stderr)
	if ke == nil || !strings.Contains(ke.Msg, fpScoped) || strings.Contains(ke.Msg, fpGlobal) {
		t.Fatalf("s.hostKeyChangedError = %+v, want scoped %s (not global %s)", ke, fpScoped, fpGlobal)
	}
	if err := s.sshError(h, exitErr255(t), stderr); err == nil {
		t.Fatal("s.sshError returned nil")
	} else {
		var ue *UserError
		if !errors.As(err, &ue) || ue.Code != "host_key_changed" || !strings.Contains(ue.Msg, fpScoped) || strings.Contains(ue.Msg, fpGlobal) {
			t.Fatalf("s.sshError = %+v, want scoped host_key_changed %s", err, fpScoped)
		}
	}

	if runtime.GOOS != "windows" {
		logPath := loggingSSH(t)
		ctx := context.Background()
		if _, err := sshClient.ConfigValues(ctx); err != nil {
			t.Fatalf("ConfigValues: %v", err)
		}
		if _, err := sshClient.VerboseLog(ctx); err != nil {
			t.Fatalf("VerboseLog: %v", err)
		}
		runs := loggedArgs(t, logPath)
		if len(runs) != 3 {
			t.Fatalf("expected 3 fake ssh runs (ConfigValues, VerboseLog SetEnv check, VerboseLog), got %d: %q", len(runs), runs)
		}
		wantWrapper := s.WrapperConfigPath(h)
		for i, name := range []string{"ConfigValues", "VerboseLog SetEnv check", "VerboseLog"} {
			if !hasRun(runs[i], []string{"-F", wantWrapper}) {
				t.Errorf("%s did not use scoped wrapper %s: %q", name, wantWrapper, runs[i])
			}
			if !slices.Contains(runs[i], wantPinOpt) {
				t.Errorf("%s did not use scoped pin %s: %q", name, wantPinOpt, runs[i])
			}
		}
	}
}

func TestEmptyStoreRootsDoNotTouchCWD(t *testing.T) {
	cwd := t.TempDir()
	t.Chdir(cwd)

	// Seed files in CWD that an unguarded empty-root Store would wrongly read.
	if err := os.WriteFile(filepath.Join(cwd, "last.json"), []byte(`{"host":"cwd","id":"s1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cwd, "launcher.json"), []byte(`{"sessions":{"cwd":[{"id":"s1"}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(cwd, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cwd, ".ssh", "config"), []byte("Host cwd-leak\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(t.TempDir(), "proc-run"))

	empty := NewStore(Roots{})
	if d := empty.ControlDir(); d != "" {
		t.Fatalf("empty.ControlDir() = %q, want empty", d)
	}
	if _, err := os.Stat(filepath.Join(cwd, "cm")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty.ControlDir() created ./cm in CWD: err=%v", err)
	}
	if c := empty.LoadSessionCache(); c.Last != nil || len(c.Sessions) != 0 {
		t.Fatalf("empty.LoadSessionCache() read from CWD: %+v", c)
	}
	if err := os.Remove(filepath.Join(cwd, "last.json")); err != nil {
		t.Fatal(err)
	}
	empty.RememberLast("box", "s1", "demo")
	if _, err := os.Stat(filepath.Join(cwd, "last.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty.RememberLast() wrote ./last.json in CWD: err=%v", err)
	}

	cfgOnly := NewStore(Roots{ConfigDir: t.TempDir()})
	def, err := cfgOnly.DefaultSSHConfig()
	if err != nil {
		t.Fatalf("cfgOnly.DefaultSSHConfig: %v", err)
	}
	b, err := os.ReadFile(def)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), ".ssh/config") || strings.Contains(string(b), `.ssh\config`) {
		t.Fatalf("cfgOnly.DefaultSSHConfig with empty HomeDir included relative .ssh/config:\n%s", b)
	}
}

func TestStoreBaselineRootStepsAndWithStoreContext(t *testing.T) {
	t.Parallel()
	s1 := newTestStore(t, nil)
	s2 := newTestStore(t, nil)

	wantBase := HostBaseline{Files: map[string]string{"~/.bashrc": "abc"}, CrontabHash: "NONE"}
	if err := s1.SaveBaseline("box", wantBase); err != nil {
		t.Fatalf("s1.SaveBaseline: %v", err)
	}
	gotBase, ok, err := s1.LoadBaseline("box")
	if err != nil || !ok || gotBase.Files["~/.bashrc"] != "abc" {
		t.Fatalf("s1.LoadBaseline = (%+v, %v, %v)", gotBase, ok, err)
	}
	if _, ok, err := s2.LoadBaseline("box"); err != nil || ok {
		t.Fatalf("s2.LoadBaseline leaked s1: ok=%v err=%v", ok, err)
	}

	if err := s1.RecordRootSteps(RootStepRecord{Host: "box", User: "me", Steps: []string{"kvm-acl"}}); err != nil {
		t.Fatalf("s1.RecordRootSteps: %v", err)
	}
	gotRS, ok, err := s1.LoadRootSteps("box")
	if err != nil || !ok || len(gotRS.Steps) != 1 || gotRS.Steps[0] != "kvm-acl" {
		t.Fatalf("s1.LoadRootSteps = (%+v, %v, %v)", gotRS, ok, err)
	}
	if _, ok, err := s2.LoadRootSteps("box"); err != nil || ok {
		t.Fatalf("s2.LoadRootSteps leaked s1: ok=%v err=%v", ok, err)
	}

	ctx := WithStore(context.Background(), s1)
	if err := s1.SaveHosts(ctx, []Host{{Name: "box", SSH: "dev@box"}}); err != nil {
		t.Fatalf("s1.SaveHosts: %v", err)
	}
	if sshT := NewSSH(ctx, Host{Name: "box", SSH: "dev@box"}, false); sshT.Store != s1 {
		t.Fatalf("NewSSH(WithStore) Store = %p, want %p", sshT.Store, s1)
	}
	has1, err := hasSavedHost(storeFromContext(ctx), "box")
	if err != nil || !has1 {
		t.Fatalf("hasSavedHost(s1, box) = (%v, %v), want (true, nil)", has1, err)
	}
	has2, err := hasSavedHost(s2, "box")
	if err != nil || has2 {
		t.Fatalf("hasSavedHost(s2, box) = (%v, %v), want (false, nil)", has2, err)
	}
}

type routeStoreTestLifecycle struct {
	tr Transport
}

func (l *routeStoreTestLifecycle) Status(context.Context) (string, error) { return MachineRunning, nil }
func (l *routeStoreTestLifecycle) Start(context.Context) error            { return nil }
func (l *routeStoreTestLifecycle) Stop(context.Context) error             { return nil }
func (l *routeStoreTestLifecycle) Destroy(context.Context) error          { return nil }
func (l *routeStoreTestLifecycle) Transport(context.Context, bool) (Transport, error) {
	return l.tr, nil
}

func TestRouteToAttachesContextStoreToProviderSSH(t *testing.T) {
	t.Parallel()
	st := newIsolatedTestStore(t)
	h := Host{Name: "limabox", Machine: &Machine{Provider: "lima-stub", ID: "vm-1"}}
	rawSSH := &SSH{Host: Host{Name: "limabox", SSH: "dev@127.0.0.1"}}
	ctx := WithStore(context.Background(), st)
	ctx = WithMachineOpener(ctx, func(Host) (Lifecycle, error) {
		return &routeStoreTestLifecycle{tr: rawSSH}, nil
	})
	rt, err := routeTo(ctx, h, false)
	if err != nil {
		t.Fatalf("routeTo: %v", err)
	}
	gotSSH, ok := rt.t.(*SSH)
	if !ok {
		t.Fatalf("routeTo transport type = %T, want *SSH", rt.t)
	}
	if gotSSH.Store != st {
		t.Fatalf("routeTo(*SSH).Store = %p, want %p", gotSSH.Store, st)
	}
	if rawSSH.Store != nil {
		t.Fatal("routeTo mutated provider's original *SSH instance instead of cloning")
	}
}
