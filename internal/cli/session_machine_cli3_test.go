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
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/onboard"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/provider"
)

func newIsolatedCLIStore(t *testing.T) *client.Store {
	t.Helper()
	root := t.TempDir()
	return client.NewStore(client.Roots{
		ConfigDir:  filepath.Join(root, "config"),
		CacheDir:   filepath.Join(root, "cache"),
		StateDir:   filepath.Join(root, "state"),
		HomeDir:    filepath.Join(root, "home"),
		RuntimeDir: filepath.Join(root, "run"),
	})
}

func TestOnboardCreateAndRmGoneUseContextStoreAndLockIdentity(t *testing.T) {
	defStore := newIsolatedCLIStore(t)
	t.Setenv("XDG_CONFIG_HOME", defStore.ConfigDir())
	t.Setenv("XDG_STATE_HOME", defStore.StateDir())
	t.Setenv("XDG_CACHE_HOME", defStore.CacheDir())
	iso := newIsolatedCLIStore(t)

	// 1. onboard.Create uses StoreFromContext(ctx), leaving DefaultStore untouched.
	fp := &fakeE2BProvider{
		machines: map[string]*fakeE2BMachine{},
		onCreate: func(_ int, _ provider.Request, _ *fakeE2BMachine) error {
			return nil
		},
	}
	h, err := onboard.Create(client.WithStore(context.Background(), iso), fp, provider.Request{
		Name:    "m-iso",
		Session: "iso",
	})
	if err != nil {
		t.Fatalf("onboard.Create: %v", err)
	}
	if _, err := iso.FindHost(h.Name); err != nil {
		t.Fatalf("iso.FindHost(%q): %v", h.Name, err)
	}
	if _, err := defStore.FindHost(h.Name); err == nil {
		t.Fatalf("onboard.Create wrote %q into DefaultStore instead of contextual Store", h.Name)
	}

	// 2. rmGoneSessionMachine uses st.ForgetFolderSessionsByID and refuses when host changed under lock.
	provName := "fakeiso-" + strings.ReplaceAll(t.Name(), "/", "-")
	hOld := client.Host{
		Name:    "m-race",
		Machine: &client.Machine{Provider: provName, ID: "sb-old", Session: "race", SessionID: "k2m4"},
	}
	hNew := client.Host{
		Name:    "m-race",
		Machine: &client.Machine{Provider: provName, ID: "sb-new", Session: "race", SessionID: "t2v4"},
	}
	if err := iso.SaveHost(context.Background(), hOld); err != nil {
		t.Fatal(err)
	}
	writeFolderSession := func(st *client.Store, host, sessID string) {
		t.Helper()
		if err := os.MkdirAll(st.StateDir(), 0o700); err != nil {
			t.Fatal(err)
		}
		raw := `{"entries":[{"folder":"/work/race","agent":"claude","host":"` + host + `","session_id":"` + sessID + `"}]}` + "\n"
		if err := os.WriteFile(filepath.Join(st.StateDir(), "folder-sessions.json"), []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	readFolderSessionFile := func(st *client.Store) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(st.StateDir(), "folder-sessions.json"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	writeFolderSession(defStore, "m-race", "k2m4")
	writeFolderSession(iso, "m-race", "k2m4")

	// Simulate host replacement while waiting on interactive confirmation.
	origBefore := beforeChoice
	t.Cleanup(func() { beforeChoice = origBefore })
	beforeChoice = func() {
		_ = iso.SaveHost(context.Background(), hNew)
	}
	tty := true
	ios := &IOStreams{
		In:     strings.NewReader("y\n"),
		Out:    &bytes.Buffer{},
		ErrOut: &bytes.Buffer{},
		InTTY:  &tty,
		OutTTY: &tty,
		ErrTTY: &tty,
	}
	ctx := withIO(client.WithStore(context.Background(), iso), ios)
	cmd := &cobra.Command{Use: "rm"}
	cmd.SetContext(ctx)
	attachIO(cmd, ios)
	err = rmGoneSessionMachine(ctx, cmd, address{host: hOld, ref: "race"}, false)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "host_changed" {
		t.Fatalf("rmGoneSessionMachine with replaced host = %v, want host_changed", err)
	}
	saved, ferr := iso.FindHost("m-race")
	if ferr != nil || saved.Machine == nil || saved.Machine.ID != "sb-new" {
		t.Fatalf("replaced host was deleted or altered: %+v (%v)", saved, ferr)
	}

	// Now forget hNew with yes=true: iso folder session and cache are wiped under lock, DefaultStore untouched.
	beforeChoice = nil
	writeFolderSession(iso, "m-race", "t2v4")
	iso.RememberSessions(map[string][]client.Session{"m-race": {{ID: "t2v4", Name: "race"}}})
	if err := rmGoneSessionMachine(ctx, cmd, address{host: hNew, ref: "race"}, true); err != nil {
		t.Fatalf("rmGoneSessionMachine(hNew): %v", err)
	}
	if _, err := iso.FindHost("m-race"); err == nil {
		t.Fatal("hNew still present in iso after rmGoneSessionMachine")
	}
	if got := readFolderSessionFile(iso); strings.Contains(got, `"t2v4"`) {
		t.Fatalf("iso folder session not cleaned: %s", got)
	}
	if got := iso.LoadSessionCache().Sessions["m-race"]; len(got) != 0 {
		t.Fatalf("iso session cache not cleaned: %+v", got)
	}
	if got := readFolderSessionFile(defStore); !strings.Contains(got, `"k2m4"`) {
		t.Fatalf("DefaultStore folder session was unexpectedly modified: %s", got)
	}

	// 3. When hosts.toml already lacks the host (host_not_found), rmGoneSessionMachine
	// must not wipe folder sessions or session cache entries for that host name.
	hMissing := client.Host{
		Name:    "m-gone",
		Machine: &client.Machine{Provider: provName, ID: "sb-gone", Session: "gone", SessionID: "g2h4"},
	}
	writeFolderSession(iso, "m-gone", "g2h4")
	iso.RememberSessions(map[string][]client.Session{"m-gone": {{ID: "g2h4", Name: "gone"}}})
	if err := rmGoneSessionMachine(ctx, cmd, address{host: hMissing, ref: "gone"}, true); err != nil {
		t.Fatalf("rmGoneSessionMachine(host_not_found): %v", err)
	}
	if got := readFolderSessionFile(iso); !strings.Contains(got, `"g2h4"`) {
		t.Fatalf("host_not_found unexpectedly wiped folder session: %s", got)
	}
	if got := iso.LoadSessionCache().Sessions["m-gone"]; len(got) != 1 || got[0].ID != "g2h4" {
		t.Fatalf("host_not_found unexpectedly wiped session cache: %+v", got)
	}
}

func TestRollbackSessionMachineReportsForgetFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("read-only config directory permission check requires non-root user")
	}
	t.Run("rollbackSessionMachine returns cleanup_failed without duplicate printing", func(t *testing.T) {
		iso := newIsolatedCLIStore(t)
		provName := "fakeroll-" + strings.ReplaceAll(t.Name(), "/", "-")
		m := &fakeE2BMachine{tr: &fakeE2BTransport{Transport: &clienttest.Transport{}}, state: client.MachineRunning}
		client.RegisterProvider(provName, func(client.Host) (client.Lifecycle, error) { return m, nil })

		h := client.Host{
			Name:    "m-rb",
			Machine: &client.Machine{Provider: provName, ID: "sb-rb", Session: "rb"},
		}
		if err := iso.SaveHost(context.Background(), h); err != nil {
			t.Fatal(err)
		}
		// Make hosts.toml directory read-only so SaveHosts inside ForgetHostIfUnchanged fails.
		cfgDir := filepath.Dir(iso.HostsPath())
		if err := os.Chmod(cfgDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(cfgDir, 0o700) })

		var errBuf bytes.Buffer
		ios := &IOStreams{In: strings.NewReader(""), Out: &bytes.Buffer{}, ErrOut: &errBuf}
		a := newApp(engine.Deps{Store: iso}, localSessionHooks{})
		ctx := withIO(withApp(client.WithStore(context.Background(), iso), a), ios)
		cmd := &cobra.Command{Use: "new"}
		cmd.SetContext(ctx)
		attachIO(cmd, ios)

		err := rollbackSessionMachine(ctx, cmd, h)
		var ee *engine.Error
		if !errors.As(err, &ee) || ee.Code != "cleanup_failed" {
			t.Fatalf("rollbackSessionMachine err = %v, want cleanup_failed engine.Error", err)
		}
		if errBuf.Len() != 0 {
			t.Fatalf("rollbackSessionMachine printed directly to stderr instead of returning once:\n%s", errBuf.String())
		}
	})

	t.Run("createAndStartSessionMachine preserves primary wall_floor cause and reports forget failure once", func(t *testing.T) {
		for _, asJSON := range []bool{false, true} {
			name := "text"
			if asJSON {
				name = "json"
			}
			t.Run(name, func(t *testing.T) {
				cfgDir := ""
				newFakeE2BProvider(t, func(_ int, _ provider.Request, m *fakeE2BMachine) error {
					m.tr.Answers["sandbox.probe"] = gvisorProbe()
					m.tr.Answers["sandbox.prepare"] = api.PrepareResult{Level: api.LevelGVisor, Driver: "gvisor", BootMS: 50, Arch: "amd64"}
					m.onDestroy = func() {
						cfgDir = filepath.Dir(client.HostsPath())
						_ = os.Chmod(cfgDir, 0o500)
					}
					return nil
				})
				t.Cleanup(func() {
					if cfgDir != "" {
						_ = os.Chmod(cfgDir, 0o700)
					}
				})

				args := []string{"new", "--machine", "e2b", "--name", "rbfloor", "--detach", "--wall", "none"}
				if asJSON {
					args = append(args, "--json")
				}
				var out, errOut bytes.Buffer
				ios := &IOStreams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut}
				a := defaultApp()
				root := rootWithAppAndIO(a, ios)
				root.SetArgs(args)
				cmd, err := root.ExecuteContextC(withIO(withApp(context.Background(), a), ios))
				if err == nil {
					t.Fatal("expected wall_floor + rollback forget failure, got nil")
				}
				rep := describe(err, cmd)
				if rep.code != "wall_floor" || rep.kind != client.KindRefused {
					t.Fatalf("describe() = {code:%q kind:%v msg:%q}, want wall_floor + KindRefused", rep.code, rep.kind, rep.msg)
				}
				if !strings.Contains(rep.msg, "could not forget m-rbfloor") {
					t.Fatalf("describe().msg missing cleanup failure: %q", rep.msg)
				}
				if !strings.Contains(rep.try, "--downgrade") || !strings.Contains(rep.try, "host rm m-rbfloor") {
					t.Fatalf("describe().try missing primary or cleanup hint: %q", rep.try)
				}
				var ue *client.UserError
				var ee *engine.Error
				if !errors.As(err, &ue) || ue.Code != "wall_floor" {
					t.Fatalf("errors.As UserError failed: %v", err)
				}
				if !errors.As(err, &ee) || ee.Code != "cleanup_failed" {
					t.Fatalf("errors.As engine.Error cleanup_failed failed: %v", err)
				}

				// Nothing about forget failure was printed during rollback itself.
				if strings.Contains(errOut.String(), "could not forget m-rbfloor") {
					t.Fatalf("rollback printed forget failure before finish():\n%s", errOut.String())
				}
				// Render through finish() once and check the cleanup failure appears exactly once.
				var finishErr bytes.Buffer
				code := finish(&finishErr, err, cmd, false, false, asJSON, nil)
				if code != 5 {
					t.Fatalf("finish() exit code = %d, want 5 (KindRefused)", code)
				}
				rendered := finishErr.String()
				if got := strings.Count(rendered, "could not forget m-rbfloor"); got != 1 {
					t.Fatalf("expected cleanup failure once in rendered stderr, got %d:\n%s", got, rendered)
				}
				if asJSON {
					var env struct {
						Error struct {
							Code    string `json:"code"`
							Message string `json:"message"`
							Try     string `json:"try"`
						} `json:"error"`
					}
					if jerr := json.Unmarshal(bytes.TrimSpace(finishErr.Bytes()), &env); jerr != nil {
						t.Fatalf("invalid JSON error: %v\n%s", jerr, rendered)
					}
					if env.Error.Code != "wall_floor" || !strings.Contains(env.Error.Message, "could not forget m-rbfloor") || !strings.Contains(env.Error.Try, "host rm m-rbfloor") {
						t.Fatalf("unexpected JSON error payload: %+v", env.Error)
					}
				}
			})
		}
	})
}

func TestBatchCountPreservesNoWaitAttachAndStopsOnCancel(t *testing.T) {
	// 1. runNewAutoCount keeps RemoveWaitAttach=false for --rm --count and stops on cancel.
	var captured []api.NewArgs
	var placeCalls int
	_, tr := withFake(t, nil)
	tr.Answers = map[string]any{}
	tr.OnNew = func(a api.NewArgs) {
		captured = append(captured, a)
	}
	h := client.Host{Name: "alpha", WallFloor: api.LevelGVisor, Machine: &client.Machine{Provider: "fake", ID: "fake-a"}}
	if err := client.SaveHosts(context.Background(), []client.Host{h}); err != nil {
		t.Fatal(err)
	}
	origFacts := autoFetchFacts
	t.Cleanup(func() { autoFetchFacts = origFacts })
	autoFetchFacts = func(_ context.Context, pool []client.Host, _ time.Duration) map[string]client.FactsResult {
		placeCalls++
		return map[string]client.FactsResult{
			"alpha": {Host: pool[0], Awake: true, Facts: &api.HostFacts{Arch: "amd64", Level: api.LevelGVisor, Room: 16 << 30, DiskFree: 40 << 30}},
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	var out, errOut bytes.Buffer
	ios := &IOStreams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut}
	a := defaultApp()
	root := rootWithAppAndIO(a, ios)
	root.SetArgs([]string{"new", "auto", "--count", "2", "--rm", "--wall", "gvisor", "--", "true"})
	if _, err := root.ExecuteContextC(withIO(withApp(ctx, a), ios)); err != nil {
		t.Fatalf("new auto --count 2 --rm: %v (err=%q)", err, errOut.String())
	}
	if len(captured) != 2 {
		t.Fatalf("captured %d starts, want 2", len(captured))
	}
	for i, got := range captured {
		if !got.RemoveOnExit || got.RemoveWaitAttach {
			t.Errorf("auto count start %d: RemoveOnExit=%v RemoveWaitAttach=%v, want (true, false)", i, got.RemoveOnExit, got.RemoveWaitAttach)
		}
	}

	// Cancel before batch loop runs: must not invoke placement 5 times.
	cancel()
	placeCalls = 0
	root2 := rootWithAppAndIO(a, ios)
	root2.SetArgs([]string{"new", "auto", "--count", "5", "--detach", "--wall", "gvisor", "--", "true"})
	if _, err := root2.ExecuteContextC(withIO(withApp(ctx, a), ios)); err == nil {
		t.Fatal("cancelled new auto --count 5 succeeded, want error")
	}
	if placeCalls > 1 {
		t.Fatalf("cancelled new auto --count 5 kept looping (placeCalls=%d)", placeCalls)
	}

	// 2. runNewMachineCount keeps RemoveWaitAttach=false for --rm --count and stops on cancel.
	var mu sync.Mutex
	var machineCaptured []api.NewArgs
	var cancelRun context.CancelFunc
	cancelAfterFirst := false
	fp := newFakeE2BProvider(t, func(idx int, _ provider.Request, m *fakeE2BMachine) error {
		m.tr.Answers["sandbox.probe"] = gvisorProbe()
		m.tr.Answers["sandbox.prepare"] = api.PrepareResult{Level: api.LevelGVisor, Driver: "gvisor", BootMS: 50, Arch: "amd64"}
		m.tr.OnNew = func(a api.NewArgs) {
			mu.Lock()
			machineCaptured = append(machineCaptured, a)
			shouldCancel := cancelAfterFirst && idx == 1
			cb := cancelRun
			mu.Unlock()
			if shouldCancel && cb != nil {
				cb()
			}
		}
		return nil
	})

	var mOut, mErr bytes.Buffer
	mIOS := &IOStreams{In: strings.NewReader(""), Out: &mOut, ErrOut: &mErr}
	mApp := defaultApp()
	mRoot := rootWithAppAndIO(mApp, mIOS)
	mRoot.SetArgs([]string{"new", "--machine", "e2b", "--name", "job", "--count", "2", "--rm", "--wall", "gvisor", "--", "true"})
	if _, err := mRoot.ExecuteContextC(withIO(withApp(context.Background(), mApp), mIOS)); err != nil {
		t.Fatalf("new --machine e2b --count 2 --rm: %v (err=%q)", err, mErr.String())
	}
	if len(machineCaptured) != 2 {
		t.Fatalf("machine count captured %d starts, want 2", len(machineCaptured))
	}
	for i, got := range machineCaptured {
		if !got.RemoveOnExit || got.RemoveWaitAttach {
			t.Errorf("machine count start %d: RemoveOnExit=%v RemoveWaitAttach=%v, want (true, false)", i, got.RemoveOnExit, got.RemoveWaitAttach)
		}
	}

	// Cancelling after the first machine stops runNewMachineCount immediately instead of creating 5 machines.
	fp.mu.Lock()
	fp.next = 0
	fp.reqs = nil
	fp.mu.Unlock()
	mu.Lock()
	cancelAfterFirst = true
	mCtx, mCancel := context.WithCancel(context.Background())
	cancelRun = mCancel
	mu.Unlock()
	defer mCancel()

	mOut.Reset()
	mErr.Reset()
	mRoot2 := rootWithAppAndIO(mApp, mIOS)
	mRoot2.SetArgs([]string{"new", "--machine", "e2b", "--name", "stop", "--count", "5", "--detach", "--wall", "gvisor", "--", "true"})
	if _, err := mRoot2.ExecuteContextC(withIO(withApp(mCtx, mApp), mIOS)); err == nil {
		t.Fatal("cancelled new --machine e2b --count 5 succeeded, want cancellation error")
	}
	fp.mu.Lock()
	createdOnCancel := fp.next
	fp.mu.Unlock()
	if createdOnCancel != 1 {
		t.Fatalf("cancelled new --machine e2b --count 5 created %d machines, want 1", createdOnCancel)
	}
}

func TestResolveRemoteRepoOriginFailsClosedOnRPCError(t *testing.T) {
	if resolveRemoteRepoOrigin != nil {
		t.Fatalf("resolveRemoteRepoOrigin default must be nil so engine's fail-closed check runs")
	}
	_, tr := withFake(t, nil)
	tr.Fail(api.OpRepoInfo, &proto.Error{Code: "git_op", Message: "git timed out"})
	if err := client.SaveHosts(context.Background(), []client.Host{
		{Name: "box", Machine: &client.Machine{Provider: "fake", ID: "fake-box"}},
	}); err != nil {
		t.Fatal(err)
	}
	writeConfigFiles(t, "[repos.\"github.com/acme/repo\"]\n[repos.\"github.com/acme/repo\".network]\ndeny = [\"blocked.example\"]\n", "")

	_, errOut, code := mainRun(t, "new", "box", "--detach", "--dir", "/work/repo", "--wall", "none", "--downgrade", "--", "true")
	if code == 0 || !strings.Contains(errOut, "git timed out") {
		t.Fatalf("new with repo.info git_op failure: code=%d err=%q, want fail-closed git timed out", code, errOut)
	}
}

func TestPortsOpenUsesStoreAndSafeTypedAddressHints(t *testing.T) {
	// 1. Safe hints on invalid host/session and invalid port.
	got, code := lineErr(t, "ports", "box/bad session", "--open", "abc")
	if code != 2 || strings.Contains(got, "bad session") || !strings.Contains(got, brand.Name+" ports <host>/<ID> --open 3000") {
		t.Fatalf("ports invalid target/port hint: code=%d out=%q", code, got)
	}
	got, code = lineErr(t, "ports", "box/bad session", "--open", "evil;id", "--json")
	if code != 2 || strings.Contains(got, "bad session") || strings.Contains(got, "evil;id") || !strings.Contains(got, brand.Name+" ports <host>/<ID> --open 3000") {
		t.Fatalf("ports --open --json hint: code=%d out=%q", code, got)
	}

	// 2. Isolated Store forward registry lookup does not read DefaultStore.
	iso := newIsolatedCLIStore(t)
	def := newIsolatedCLIStore(t)
	t.Setenv("XDG_STATE_HOME", def.StateDir())

	relDef := def.RegisterActiveForward("box", "k2m4", 3000, 13000)
	defer relDef()
	if _, ok := iso.LookupActiveForward("box", "k2m4", 3000); ok {
		t.Fatal("isolated Store saw DefaultStore active forward")
	}
	relIso := iso.RegisterActiveForward("box", "k2m4", 3000, 14000)
	defer relIso()
	rec, ok := iso.LookupActiveForward("box", "k2m4", 3000)
	if !ok || rec.LocalPort != 14000 {
		t.Fatalf("iso.LookupActiveForward = (%+v, %v), want LocalPort=14000", rec, ok)
	}
	_ = io.Discard
}
