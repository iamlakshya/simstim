package tui

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

type saveContextKey struct{}

// A cancel before SaveHost writes aborts the save, because SaveHost receives
// the launcher's context.
func TestACancelBeforeSaveHostWritesNothing(t *testing.T) {
	be := newFakeBackend()
	be.hosts = []client.Host{{Name: "kept", SSH: "kept"}}
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), saveContextKey{}, "kept"))
	defer cancel()
	m := New(ctx, be, Options{Now: func() time.Time { return now }})
	be.mu.Lock()
	firstLoad := be.loadCtx
	be.loadCtx = nil
	be.mu.Unlock()
	if firstLoad != ctx {
		t.Errorf("New loaded hosts with the context %v, want the launcher's own", firstLoad)
	}
	be.saveGate, be.saving = make(chan struct{}), make(chan struct{})
	cmd := m.saveHosts(client.Host{Name: "new", SSH: "new"}, false)
	got := make(chan tea.Msg, 1)
	go func() { got <- cmd() }()
	<-be.saving
	be.mu.Lock()
	savedCtx := be.saveCtx
	be.mu.Unlock()
	if savedCtx == nil || savedCtx.Value(saveContextKey{}) != "kept" {
		t.Errorf("the save lost the launcher's context values: %v", savedCtx)
	}
	cancel()
	close(be.saveGate)
	var msg tea.Msg
	select {
	case msg = <-got:
	case <-time.After(10 * time.Second):
		t.Fatal("the save never ended")
	}
	if saved, ok := msg.(hostSavedMsg); !ok || !errors.Is(saved.err, context.Canceled) {
		t.Errorf("the save after a cancel: %#v", msg)
	}
	be.mu.Lock()
	defer be.mu.Unlock()
	if len(be.saved) != 0 {
		t.Errorf("the launcher saved %v after the cancel", be.saved)
	}
	if len(be.hosts) != 1 || be.hosts[0].Name != "kept" {
		t.Errorf("the hosts changed to %v", be.hosts)
	}
}

// A cancel before RemoveHost writes aborts the removal, because RemoveHost
// receives the launcher's context.
func TestACancelBeforeRemoveHostRemovesNothing(t *testing.T) {
	be := newFakeBackend()
	be.hosts = []client.Host{{Name: "kept", SSH: "kept"}}
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), saveContextKey{}, "kept"))
	defer cancel()
	m := New(ctx, be, Options{Now: func() time.Time { return now }})
	be.removeGate, be.removing = make(chan struct{}), make(chan struct{})
	cmd := m.saveHosts(client.Host{Name: "kept", SSH: "kept"}, true)
	got := make(chan tea.Msg, 1)
	go func() { got <- cmd() }()
	<-be.removing
	be.mu.Lock()
	removedCtx := be.removeCtx
	be.mu.Unlock()
	if removedCtx == nil || removedCtx.Value(saveContextKey{}) != "kept" {
		t.Errorf("the remove lost the launcher's context values: %v", removedCtx)
	}
	cancel()
	close(be.removeGate)
	var msg tea.Msg
	select {
	case msg = <-got:
	case <-time.After(10 * time.Second):
		t.Fatal("the remove never ended")
	}
	if saved, ok := msg.(hostSavedMsg); !ok || !errors.Is(saved.err, context.Canceled) {
		t.Errorf("the remove after a cancel: %#v", msg)
	}
	be.mu.Lock()
	defer be.mu.Unlock()
	if len(be.saved) != 0 {
		t.Errorf("the launcher saved %v after the cancel", be.saved)
	}
	if len(be.hosts) != 1 || be.hosts[0].Name != "kept" {
		t.Errorf("the hosts changed to %v", be.hosts)
	}
}

// The launcher's real save and remove write nothing once their context has
// ended, as client.SaveHostLocked and client.RemoveHost do.
func TestTheLaunchersSaveStopsAtACancel(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	if err := client.SaveHosts(context.Background(), []client.Host{{Name: "kept", SSH: "kept"}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := (realBackend{}).SaveHost(ctx, client.Host{Name: "new", SSH: "new"}); !errors.Is(err, context.Canceled) {
		t.Errorf("the launcher's save after a cancel = %v", err)
	}
	if _, err := (realBackend{}).RemoveHost(ctx, client.Host{Name: "kept", SSH: "kept"}); !errors.Is(err, context.Canceled) {
		t.Errorf("the launcher's remove after a cancel = %v", err)
	}
	if _, err := (realBackend{}).LoadHosts(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("the launcher's load after a cancel = %v", err)
	}
	if hosts, err := client.LoadHosts(); err != nil || len(hosts) != 1 || hosts[0].Name != "kept" {
		t.Errorf("the hosts after the cancel: %+v, %v", hosts, err)
	}
}

func seedLauncherHostFiles(t *testing.T, hosts []client.Host) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	if err := client.SaveHosts(context.Background(), hosts); err != nil {
		t.Fatalf("SaveHosts: %v", err)
	}
}

func writeNonEmptyBlockerDir(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.WriteFile(filepath.Join(path, "blocker"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write blocker in %s: %v", path, err)
	}
}

// Removing a host in the launcher locks and re-reads hosts.toml through the
// shared client.RemoveHost path, so a host added from a second goroutine
// between the launcher's load and its remove is kept, and the removed host's
// local state and pin files are cleaned up.
func TestLauncherRemoveKeepsHostAddedConcurrently(t *testing.T) {
	seedLauncherHostFiles(t, []client.Host{
		{Name: "alpha", SSH: "me@alpha"},
		{Name: "beta", SSH: "me@beta"},
	})
	for _, p := range []string{
		client.RemovalRecordPath("alpha"),
		client.BaselinePath("alpha"),
		client.RootStepsPath("alpha"),
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pinPath, err := client.PinPath("alpha")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(pinPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pinPath, []byte("pin\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	m := New(ctx, realBackend{}, Options{Now: func() time.Time { return now }})
	m.after = func(time.Duration, tea.Msg) tea.Cmd { return nil }
	t.Cleanup(func() { cancel(); m.Close() })

	// Add gamma from a second goroutine after the launcher loaded [alpha, beta].
	added := make(chan error, 1)
	go func() {
		added <- client.SaveHost(ctx, client.Host{Name: "gamma", SSH: "me@gamma"})
	}()
	if err := <-added; err != nil {
		t.Fatalf("concurrent SaveHost: %v", err)
	}

	alpha := m.hostByName("alpha")
	if alpha == nil {
		t.Fatal("launcher did not load alpha")
	}
	cmd := removeHostDialog(alpha.host).run(m)
	msg := hostSaveReply(t, cmd())
	if msg.err != nil {
		t.Fatalf("launcher remove failed: %v", msg.err)
	}
	_, _ = m.Update(msg)

	if m.hostByName("alpha") != nil {
		t.Fatal("launcher kept alpha after removal")
	}
	got, err := client.LoadHosts()
	if err != nil {
		t.Fatalf("LoadHosts: %v", err)
	}
	var names []string
	for _, h := range got {
		names = append(names, h.Name)
	}
	if strings.Join(names, ",") != "beta,gamma" {
		t.Fatalf("hosts after launcher remove = %v, want [beta gamma]", names)
	}
	for _, p := range []string{
		client.RemovalRecordPath("alpha"),
		client.BaselinePath("alpha"),
		client.RootStepsPath("alpha"),
		pinPath,
	} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("leftover file %s remained after launcher remove (err=%v)", p, err)
		}
	}
	hasToast(t, m, "Forgot alpha. Its sessions and the helper stay on the host.")
}

// Removing a host while another command holds its lock fails fast with
// host_busy and surfaces both the message and its "Try:" hint in a toast.
func TestLauncherRemoveWhileHostLockedReportsBusyHint(t *testing.T) {
	seedLauncherHostFiles(t, []client.Host{
		{Name: "alpha", SSH: "me@alpha"},
		{Name: "beta", SSH: "me@beta"},
	})
	ctx, cancel := context.WithCancel(context.Background())
	m := New(ctx, realBackend{}, Options{Now: func() time.Time { return now }})
	m.after = func(time.Duration, tea.Msg) tea.Cmd { return nil }
	t.Cleanup(func() { cancel(); m.Close() })

	unlock, err := client.LockHost(ctx, "alpha", "host set")
	if err != nil {
		t.Fatalf("LockHost: %v", err)
	}
	defer unlock()

	cmd := removeHostDialog(m.hostByName("alpha").host).run(m)
	msg := hostSaveReply(t, cmd())
	var ue *client.UserError
	if !errors.As(msg.err, &ue) || ue.Code != "host_busy" || ue.Hint == "" {
		t.Fatalf("locked remove err = %v, want host_busy with hint", msg.err)
	}
	_, _ = m.Update(msg)

	if m.hostByName("alpha") == nil {
		t.Fatal("failed locked remove dropped alpha from launcher")
	}
	if _, err := client.FindHost("alpha"); err != nil {
		t.Fatalf("failed locked remove deleted alpha from hosts.toml: %v", err)
	}
	if len(m.toasts.shown) == 0 {
		t.Fatal("expected error toast for locked host remove")
	}
	got := m.toasts.shown[len(m.toasts.shown)-1]
	if got.kind != toastError || !strings.Contains(got.text, "Alpha is busy: host set changes it.") || !strings.Contains(got.hint, "Wait for the other command") {
		t.Fatalf("toast = %+v, want busy error with Try hint", got)
	}
}

// Cleanup errors after hosts.toml is updated are never dropped: the launcher
// removes the host from its list and surfaces every cleanup error with a
// "Try:" hint in a toast.
func TestLauncherRemoveReportsCleanupFailureWithHint(t *testing.T) {
	seedLauncherHostFiles(t, []client.Host{
		{Name: "alpha", SSH: "me@alpha"},
		{Name: "beta", SSH: "me@beta"},
	})
	writeNonEmptyBlockerDir(t, client.RemovalRecordPath("alpha"))
	writeNonEmptyBlockerDir(t, client.BaselinePath("alpha"))

	ctx, cancel := context.WithCancel(context.Background())
	m := New(ctx, realBackend{}, Options{Now: func() time.Time { return now }})
	m.after = func(time.Duration, tea.Msg) tea.Cmd { return nil }
	t.Cleanup(func() { cancel(); m.Close() })

	cmd := removeHostDialog(m.hostByName("alpha").host).run(m)
	msg := hostSaveReply(t, cmd())
	if !client.IsCleanupError(msg.err) {
		t.Fatalf("remove err = %v, want CleanupError", msg.err)
	}
	_, _ = m.Update(msg)

	if m.hostByName("alpha") != nil {
		t.Fatal("launcher kept ghost alpha even though hosts.toml removed it")
	}
	if _, err := client.FindHost("alpha"); err == nil {
		t.Fatal("alpha remained in hosts.toml")
	}
	if _, err := client.FindHost("beta"); err != nil {
		t.Fatalf("beta was lost: %v", err)
	}
	if len(m.toasts.shown) == 0 {
		t.Fatal("expected cleanup error toast")
	}
	got := m.toasts.shown[len(m.toasts.shown)-1]
	if got.kind != toastError || !strings.Contains(got.text, "removal record") || !strings.Contains(got.text, "baseline") || got.hint == "" {
		t.Fatalf("toast = %+v, want cleanup error naming both files and a Try hint", got)
	}
}

// Saving a host from the launcher updates only that one host under lock,
// keeping hosts added concurrently and failing with host_busy when locked.
func TestLauncherSaveHostKeepsConcurrentHostAndRespectsLock(t *testing.T) {
	seedLauncherHostFiles(t, []client.Host{{Name: "alpha", SSH: "me@alpha"}})
	ctx := context.Background()

	added := make(chan error, 1)
	go func() {
		added <- client.SaveHost(ctx, client.Host{Name: "gamma", SSH: "me@gamma"})
	}()
	if err := <-added; err != nil {
		t.Fatalf("concurrent SaveHost: %v", err)
	}

	if err := (realBackend{}).SaveHost(ctx, client.Host{Name: "beta", SSH: "me@beta"}); err != nil {
		t.Fatalf("realBackend.SaveHost: %v", err)
	}
	got, err := client.LoadHosts()
	if err != nil {
		t.Fatalf("LoadHosts: %v", err)
	}
	var names []string
	for _, h := range got {
		names = append(names, h.Name)
	}
	if strings.Join(names, ",") != "alpha,beta,gamma" {
		t.Fatalf("hosts after launcher save = %v, want [alpha beta gamma]", names)
	}

	unlock, err := client.LockHost(ctx, "beta", "host set")
	if err != nil {
		t.Fatalf("LockHost: %v", err)
	}
	defer unlock()
	err = (realBackend{}).SaveHost(ctx, client.Host{Name: "beta", SSH: "me@beta", WallFloor: "process"})
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "host_busy" || ue.Hint == "" {
		t.Fatalf("locked SaveHost err = %v, want host_busy with hint", err)
	}
}

// Removing a host through an injected Engine uses its explicit Store via
// engine.ForgetHost and surfaces secrets to rotate in the confirmation toast.
func TestLauncherRemoveThroughInjectedEngineSurfacesRotateSecrets(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	st := client.NewStore(client.Roots{
		ConfigDir:  filepath.Join(root, "config"),
		CacheDir:   filepath.Join(root, "cache"),
		StateDir:   filepath.Join(root, "state"),
		HomeDir:    filepath.Join(root, "home"),
		RuntimeDir: filepath.Join(root, "run"),
	})
	eng := engine.New(engine.Deps{Store: st})

	ctx, cancel := context.WithCancel(context.Background())
	if err := st.SaveHosts(ctx, []client.Host{
		{Name: "secret-box", SSH: "me@secret-box", Secrets: []string{"ROTATE_ME"}},
		{Name: "other", SSH: "me@other"},
	}); err != nil {
		t.Fatalf("SaveHosts: %v", err)
	}
	m := New(ctx, realBackend{engine: eng}, Options{Now: func() time.Time { return now }, Engine: eng})
	m.after = func(time.Duration, tea.Msg) tea.Cmd { return nil }
	t.Cleanup(func() { cancel(); m.Close() })

	cmd := removeHostDialog(m.hostByName("secret-box").host).run(m)
	msg := hostSaveReply(t, cmd())
	if msg.err != nil {
		t.Fatalf("injected engine remove failed: %v", msg.err)
	}
	_, _ = m.Update(msg)

	if m.hostByName("secret-box") != nil {
		t.Fatal("launcher kept secret-box after removal")
	}
	if _, err := st.FindHost("secret-box"); err == nil {
		t.Fatal("secret-box remained in scoped Store")
	}
	if _, err := st.FindHost("other"); err != nil {
		t.Fatalf("other host missing from scoped Store: %v", err)
	}
	if len(m.toasts.shown) == 0 {
		t.Fatal("expected success toast with rotate-secrets hint")
	}
	got := m.toasts.shown[len(m.toasts.shown)-1]
	if got.kind != toastSuccess || !strings.Contains(got.text, "Forgot secret-box.") || !strings.Contains(got.hint, "ROTATE_ME") {
		t.Fatalf("toast = %+v, want Forgot secret-box with ROTATE_ME rotate hint", got)
	}
}
