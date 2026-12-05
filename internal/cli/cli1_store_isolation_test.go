package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/provider"
	"github.com/iamlakshya/simstim/internal/schema"
	"github.com/iamlakshya/simstim/internal/tui"
)

func TestDoctorAndFixUseInjectedStoreNotDefaultStore(t *testing.T) {
	defCfgBase := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", defCfgBase)
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())

	defSSH := filepath.Join(defCfgBase, brand.Name, "ssh")
	if err := os.MkdirAll(defSSH, 0o700); err != nil {
		t.Fatal(err)
	}
	defOrphan := filepath.Join(defSSH, "config-deforphan")
	if err := os.WriteFile(defOrphan, []byte("Host deforphan\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	isoCfg := t.TempDir()
	isoSSH := filepath.Join(isoCfg, "ssh")
	if err := os.MkdirAll(isoSSH, 0o700); err != nil {
		t.Fatal(err)
	}
	isoOrphan := filepath.Join(isoSSH, "config-isoorphan")
	if err := os.WriteFile(isoOrphan, []byte("Host isoorphan\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	isoStore := client.NewStore(client.Roots{
		ConfigDir: isoCfg,
		StateDir:  t.TempDir(),
		CacheDir:  t.TempDir(),
		HomeDir:   t.TempDir(),
	})
	a := newApp(engine.Deps{Store: isoStore}, localSessionHooks{})

	// Markdown doctor inspects injected Store, not default Store.
	var mdOut, mdErr bytes.Buffer
	mdIOS := &IOStreams{In: strings.NewReader(""), Out: &mdOut, ErrOut: &mdErr}
	mdRoot := rootWithAppAndIO(a, mdIOS)
	mdRoot.SetArgs([]string{"doctor", "--format", "markdown"})
	if err := mdRoot.Execute(); err != nil {
		t.Fatalf("doctor --format markdown: %v\nstderr=%s", err, mdErr.String())
	}
	if !strings.Contains(mdOut.String(), "Pending local fixes") {
		t.Fatalf("doctor markdown missing isolated Store orphan fix:\n%s", mdOut.String())
	}

	// doctor --fix --yes --json fixes only the injected Store's orphan.
	var out, errOut bytes.Buffer
	ios := &IOStreams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut}
	root := rootWithAppAndIO(a, ios)
	root.SetArgs([]string{"doctor", "--fix", "--yes", "--json"})
	if err := root.Execute(); err != nil {
		t.Fatalf("doctor --fix --yes --json: %v\nstderr=%s", err, errOut.String())
	}
	var res schema.DoctorResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("decode doctor JSON: %v\n%s", err, out.String())
	}
	if _, err := os.Stat(isoOrphan); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("isolated Store orphan still exists: err=%v", err)
	}
	if _, err := os.Stat(defOrphan); err != nil {
		t.Fatalf("default Store orphan was unexpectedly modified: err=%v", err)
	}
}

func TestFolderSessionsUseInjectedStoreAndWarnOnForgetError(t *testing.T) {
	defState := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", defState)
	t.Setenv("XDG_CACHE_HOME", t.TempDir())

	isoState := t.TempDir()
	isoStore := client.NewStore(client.Roots{
		ConfigDir: t.TempDir(),
		StateDir:  isoState,
		CacheDir:  t.TempDir(),
		HomeDir:   t.TempDir(),
	})
	a := newApp(engine.Deps{Store: isoStore}, localSessionHooks{})
	cmd := runCmd()
	var errOut bytes.Buffer
	ios := &IOStreams{In: strings.NewReader(""), Out: io.Discard, ErrOut: &errOut}
	attachIO(cmd, ios)
	cmd.SetContext(withApp(withIO(context.Background(), ios), a))

	workDir := t.TempDir()
	rec := client.FolderSession{
		Folder:    workDir,
		Agent:     "claude",
		Host:      "box",
		SessionID: "abcd2345",
		Name:      "work",
	}
	rememberFolderSessionOrWarn(cmd, rec)
	if _, ok, err := isoStore.LookupFolderSession(workDir, "claude", "box"); err != nil || !ok {
		t.Fatalf("rememberFolderSessionOrWarn did not write to injected Store: ok=%v err=%v", ok, err)
	}
	if _, ok, err := client.DefaultStore().LookupFolderSession(workDir, "claude", "box"); err != nil || ok {
		t.Fatalf("rememberFolderSessionOrWarn leaked into DefaultStore: ok=%v err=%v", ok, err)
	}

	// Corrupt folder-sessions.json in the injected Store so ForgetFolderSession fails
	// and verify tryReuseFolderSession warns rather than dropping the error.
	th := newTestHost(t)
	if err := os.WriteFile(filepath.Join(isoState, "folder-sessions.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	cl, ok := agents.Find("claude")
	if !ok {
		t.Fatal("claude agent missing")
	}
	sess, err := tryReuseFolderSession(cmd, th.ch, cl, workDir, rec, "", "")
	if err != nil || sess != nil {
		t.Fatalf("tryReuseFolderSession(stale) = (%+v, %v), want (nil, nil)", sess, err)
	}
	if !strings.Contains(errOut.String(), "Warning: could not remove the stale folder mapping") {
		t.Fatalf("tryReuseFolderSession dropped ForgetFolderSession error; stderr=%q", errOut.String())
	}

	// Corrupt folder-sessions.json must fail resolveOrReuseAgentSession rather than creating a duplicate session.
	if _, _, _, _, err := resolveOrReuseAgentSession(cmd, cl, agentRunOpts{}, client.Settings{}, client.Settings{}, th.ch, nil, false, workDir, "", "", nil); err == nil {
		t.Fatal("resolveOrReuseAgentSession succeeded with corrupt folder-sessions.json, want error")
	}
}

func TestPickerCachedSessionsFromStoreAndIndexedRefresh(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())

	client.DefaultStore().RememberLists(map[string]client.HostList{
		"box": {Sessions: []client.Session{{ID: "dead2345", Name: "from-default"}}, At: time.Now()},
	})

	isoStore := client.NewStore(client.Roots{
		ConfigDir: t.TempDir(),
		StateDir:  t.TempDir(),
		CacheDir:  t.TempDir(),
		HomeDir:   t.TempDir(),
	})
	isoStore.RememberLists(map[string]client.HostList{
		"box": {Sessions: []client.Session{{ID: "cafe2345", Name: "from-isolated"}}, At: time.Now()},
	})

	rows := tui.CachedSessionsFrom(isoStore.LoadSessionCache(), []string{"box"})
	if len(rows) != 1 || rows[0].Session.ID != "cafe2345" {
		t.Fatalf("CachedSessionsFrom(isoStore) = %+v, want cafe2345", rows)
	}

	// Verify pickRefresh preserves each unreachable host's cached rows accurately.
	cached := []tui.PickRow{
		{Host: "alpha", Session: client.Session{ID: "aaaa2345", Name: "a1"}},
		{Host: "beta", Session: client.Session{ID: "bbbb2345", Name: "b1"}},
		{Host: "alpha", Session: client.Session{ID: "aaaa6723", Name: "a2"}},
	}
	badHostA := client.Host{Name: "alpha", SSH: "probe.invalid"}
	badHostB := client.Host{Name: "beta", SSH: "probe.invalid"}
	ctx, cancel := context.WithTimeout(client.WithStore(context.Background(), isoStore), 5*time.Second)
	defer cancel()
	// Make listAll fail fast without dialing real SSH by cancelling ctx immediately.
	cancel()
	gotRows, err := pickRefresh([]client.Host{badHostA, badHostB}, cached)(ctx)
	if err == nil {
		t.Fatal("expected pickRefresh with all unreachable hosts to return an error")
	}
	if len(gotRows) != 3 {
		t.Fatalf("pickRefresh cached fallback count = %d (%+v), want 3", len(gotRows), gotRows)
	}
	if gotRows[0].Session.ID != "aaaa2345" || gotRows[1].Session.ID != "aaaa6723" || gotRows[2].Session.ID != "bbbb2345" {
		t.Fatalf("pickRefresh cached fallback order = %+v", gotRows)
	}
}

func TestCreateHostLocksInjectedStoreAndNotifyPassesStore(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())

	isoCfg := t.TempDir()
	isoState := t.TempDir()
	isoStore := client.NewStore(client.Roots{
		ConfigDir: isoCfg,
		StateDir:  isoState,
		CacheDir:  t.TempDir(),
		HomeDir:   t.TempDir(),
		LookupEnv: func(k string) (string, bool) {
			if k == brand.Env("PRESENCE_FILE") {
				return "/tmp/iso-presence", true
			}
			return "", false
		},
	})
	if err := isoStore.SaveHost(context.Background(), client.Host{Name: "my-vps", SSH: "dev@my-vps"}); err != nil {
		t.Fatal(err)
	}

	// Verify Store-scoped attach presence and presence file lookup.
	relIso := isoStore.RegisterLocalAttach("my-vps", "abcd2345")
	defer relIso()
	if !isoStore.IsLocallyAttached("my-vps", "abcd2345") {
		t.Fatal("isoStore.IsLocallyAttached = false, want true")
	}
	if client.DefaultStore().IsLocallyAttached("my-vps", "abcd2345") {
		t.Fatal("isoStore attach leaked into DefaultStore.IsLocallyAttached")
	}
	if got := isoStore.DefaultPresenceFile(); got != "/tmp/iso-presence" {
		t.Fatalf("isoStore.DefaultPresenceFile() = %q, want /tmp/iso-presence", got)
	}

	// Verify events --notify --install and --uninstall pass Store into NotifyServiceConfig.
	origFactory := eventsNotifierFactory
	origInstall := eventsServiceInstall
	origUninstall := eventsServiceUninstall
	t.Cleanup(func() {
		eventsNotifierFactory = origFactory
		eventsServiceInstall = origInstall
		eventsServiceUninstall = origUninstall
	})
	eventsNotifierFactory = func() (client.DesktopNotifier, error) { return &recordingNotifier{}, nil }
	var installStore, uninstallStore *client.Store
	eventsServiceInstall = func(_ context.Context, cfg client.NotifyServiceConfig) (client.NotifyServiceResult, error) {
		installStore = cfg.Store
		return client.NotifyServiceResult{Manager: "systemd", Unit: brand.Name + "-notify.service", Path: "/tmp/unit"}, nil
	}
	eventsServiceUninstall = func(_ context.Context, cfg client.NotifyServiceConfig) (client.NotifyServiceResult, error) {
		uninstallStore = cfg.Store
		return client.NotifyServiceResult{Manager: "systemd", Unit: brand.Name + "-notify.service", Path: "/tmp/unit", Removed: true}, nil
	}
	a := newApp(engine.Deps{Store: isoStore}, localSessionHooks{})
	for _, args := range [][]string{
		{"events", "my-vps", "--follow", "--notify", "--install"},
		{"events", "--notify", "--uninstall"},
	} {
		var out, errOut bytes.Buffer
		ios := &IOStreams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut}
		root := rootWithAppAndIO(a, ios)
		root.SetArgs(args)
		if err := root.Execute(); err != nil {
			t.Fatalf("%v: %v\nstderr=%s", args, err, errOut.String())
		}
	}
	if installStore != isoStore || uninstallStore != isoStore {
		t.Fatalf("notify service Store = (install=%v, uninstall=%v), want injected isoStore", installStore, uninstallStore)
	}

	// Verify createHostWithOptions acquires the host lock in isoStore (creating isoState/hosts/...),
	// not DefaultStore.
	wantCreateErr := errors.New("stop after lock")
	fakeProv := fakeCreateProvider{
		name: "iso-lock-prov",
		create: func(context.Context, provider.Request) (client.Host, error) {
			return client.Host{}, wantCreateErr
		},
	}
	ctx := withApp(context.Background(), a)
	err := createHostWithOptions(ctx, nil, fakeProv, provider.Request{Name: "lockbox"}, "", true, true)
	if !errors.Is(err, wantCreateErr) {
		t.Fatalf("createHostWithOptions err = %v, want %v", err, wantCreateErr)
	}
	lockDir := isoStore.HostStateDir("lockbox")
	if _, statErr := os.Stat(lockDir); statErr != nil {
		t.Fatalf("createHostWithOptions did not create host lock dir in injected Store (%s): %v", lockDir, statErr)
	}
	if _, statErr := os.Stat(client.DefaultStore().HostStateDir("lockbox")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("createHostWithOptions leaked host lock dir into DefaultStore: %v", statErr)
	}
}

type fakeCreateProvider struct {
	name   string
	create func(context.Context, provider.Request) (client.Host, error)
}

func (p fakeCreateProvider) Name() string { return p.name }

func (p fakeCreateProvider) Create(ctx context.Context, req provider.Request) (client.Host, error) {
	return p.create(ctx, req)
}

func (p fakeCreateProvider) Open(client.Host) (client.Lifecycle, error) { return nil, nil }
