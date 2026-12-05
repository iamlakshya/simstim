package tui

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

func TestCommandsArePerModelAndRaceFree(t *testing.T) {
	base1 := newFakeBackend()
	base1.hosts = []client.Host{{Name: "box", SSH: "dev@box"}}
	base1.state["box"] = &fakeHost{
		sessions: []client.Session{{ID: "s1", Name: "alpha", State: api.StateIdle, Alive: true}},
	}
	s1 := client.DefaultSettings()
	be1 := &settingsFakeBackend{fakeBackend: base1, settings: s1}

	base2 := newFakeBackend()
	base2.hosts = []client.Host{{Name: "box", SSH: "dev@box"}}
	base2.state["box"] = &fakeHost{
		sessions: []client.Session{{ID: "s1", Name: "alpha", State: api.StateIdle, Alive: true}},
	}
	s2 := client.DefaultSettings()
	s2.Keymap = map[string]any{"session: rename": "x"}
	be2 := &settingsFakeBackend{fakeBackend: base2, settings: s2}

	hs1 := newModelHarness(t, New(context.Background(), be1, Options{Now: func() time.Time { return now }}), base1)
	hs2 := newModelHarness(t, New(context.Background(), be2, Options{Now: func() time.Time { return now }}), base2)
	hs1.key("enter")
	hs2.key("enter")

	// Constructing m2 with custom keymap must NOT affect m1's default 'r' binding.
	hs1.key("r")
	if hs1.m.rename == nil {
		t.Fatal("m1 default 'r' rename binding was broken by m2")
	}
	hs1.key("esc")
	hs1.key("x")
	if hs1.m.rename != nil {
		t.Fatal("m2's 'x' binding leaked into m1")
	}

	// Concurrent construction and key dispatch must be data-race free under -race.
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			fb := newFakeBackend()
			st := client.DefaultSettings()
			if idx%2 == 0 {
				st.Keymap = map[string]any{"session: rename": "f4"}
			}
			m := New(context.Background(), &settingsFakeBackend{fakeBackend: fb, settings: st}, Options{Now: func() time.Time { return now }})
			defer m.Close()
			_, _ = m.Update(tea.KeyPressMsg{Code: '?', Text: "?"})
			_ = m.helpItems()
		}(i)
	}
	wg.Wait()
}

func TestKeymapBindingsPreemptNavAndNumericQuickOpen(t *testing.T) {
	base := newFakeBackend()
	base.hosts = []client.Host{{Name: "box", SSH: "dev@box"}}
	base.state["box"] = &fakeHost{
		sessions: []client.Session{
			{ID: "s1", Name: "one", State: api.StateIdle, Alive: true},
			{ID: "s2", Name: "two", State: api.StateIdle, Alive: true},
		},
	}
	s := client.DefaultSettings()
	s.Keymap = map[string]any{
		"session: rename": "j",
		"session: delete": "1",
	}
	be := &settingsFakeBackend{fakeBackend: base, settings: s}
	hs := newModelHarness(t, New(context.Background(), be, Options{Now: func() time.Time { return now }}), base)
	hs.key("enter")

	// Rebound 'j' opens rename instead of moving selection down.
	hs.key("j")
	if hs.m.rename == nil {
		t.Fatal("rebound 'j' did not start rename; navKey preempted keymap")
	}
	hs.key("esc")

	// Rebound '1' opens delete confirm instead of quick-opening session 1.
	hs.key("1")
	if _, ok := hs.m.modal.(*confirm); !ok {
		t.Fatalf("rebound '1' opened %T, want *confirm (attached=%v)", hs.m.modal, base.attached)
	}
}

func TestFooterAndHelpHintsFollowEffectiveKeymap(t *testing.T) {
	base := newFakeBackend()
	base.hosts = []client.Host{{Name: "box", SSH: "dev@box"}}
	base.state["box"] = &fakeHost{
		sessions: []client.Session{
			{ID: "s1", Name: "one", State: api.StateWorking, Alive: true},
		},
	}
	s := client.DefaultSettings()
	s.Keymap = map[string]any{
		"session: rename": "f4",
		"session: peek":   false,
		"view: commands":  "ctrl+p",
		"view: search":    "ctrl+f",
		"session: new":    "f6",
	}
	be := &settingsFakeBackend{fakeBackend: base, settings: s}
	hs := newModelHarness(t, New(context.Background(), be, Options{Now: func() time.Time { return now }}), base)
	hs.key("enter")

	out := plainScreen(hs.m)
	if strings.Contains(out, "space peek") || strings.Contains(out, "r rename") || strings.Contains(out, "ctrl+o commands") {
		t.Fatalf("sessions screen still showed hardcoded default hints:\n%s", out)
	}
	if !strings.Contains(out, "f4 rename") || !strings.Contains(out, "ctrl+p commands") {
		t.Fatalf("sessions screen missing rebound hints:\n%s", out)
	}
	if !strings.Contains(out, "ctrl+f search every host") || !strings.Contains(out, "f6 start a session") {
		t.Fatalf("prompt line missing rebound hints:\n%s", out)
	}

	// Shortcuts sheet also reflects rebound view: commands.
	hs.key("?")
	helpOut := plainScreen(hs.m)
	if !strings.Contains(helpOut, "ctrl+p") || strings.Contains(helpOut, "ctrl+o") {
		t.Fatalf("help sheet did not reflect rebound view: commands:\n%s", helpOut)
	}
}

func TestSplitEditorCommandAndOpenSettingsUsesStoreAndOutStderr(t *testing.T) {
	cases := []struct {
		in      string
		want    []string
		wantErr bool
	}{
		{`"/Applications/Visual Studio Code.app/bin/code" --wait`, []string{"/Applications/Visual Studio Code.app/bin/code", "--wait"}, false},
		{`'/path/with spaces/ed' -a "two words"`, []string{"/path/with spaces/ed", "-a", "two words"}, false},
		{`vim\ -u NONE`, []string{"vim -u", "NONE"}, false},
		{`"unclosed`, nil, true},
	}
	for _, tc := range cases {
		got, err := splitEditorCommand(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("splitEditorCommand(%q) succeeded (%v), want error", tc.in, got)
			}
			continue
		}
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("splitEditorCommand(%q) = (%v, %v), want (%v, nil)", tc.in, got, err, tc.want)
		}
	}

	dir := t.TempDir()
	st := client.NewStore(client.Roots{
		ConfigDir: filepath.Join(dir, "custom-cfg"),
		StateDir:  filepath.Join(dir, "state"),
		CacheDir:  filepath.Join(dir, "cache"),
	})
	scriptDir := filepath.Join(dir, "my editor")
	if err := os.MkdirAll(scriptDir, 0o700); err != nil {
		t.Fatal(err)
	}
	argOut := filepath.Join(dir, "captured-arg.txt")
	script := filepath.Join(scriptDir, "edit.sh")
	body := "#!/bin/sh\nprintf '%s' \"$1\" > " + client.ShellQuote(argOut) + "\necho 'stderr-to-out' >&2\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VISUAL", client.ShellQuote(script))
	t.Setenv("EDITOR", "")

	be := newFakeBackend()
	m := New(context.Background(), be, Options{
		Now:    func() time.Time { return now },
		Engine: engine.New(engine.Deps{Store: st}),
	})
	t.Cleanup(m.Close)

	outFile, err := os.CreateTemp(dir, "tty-out-*")
	if err != nil {
		t.Fatal(err)
	}
	defer outFile.Close()
	devNull, err := os.OpenFile(os.DevNull, os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer devNull.Close()

	m.exec = func(c tea.ExecCommand, fn tea.ExecCallback) tea.Cmd {
		c.SetStdin(devNull)
		c.SetStdout(outFile)
		return func() tea.Msg { return fn(c.Run()) }
	}

	cmd := m.openSettings()
	if cmd == nil {
		t.Fatal("openSettings returned nil cmd")
	}
	msg := cmd()
	edMsg, ok := msg.(editorDoneMsg)
	if !ok || edMsg.err != nil {
		t.Fatalf("openSettings result = %#v, want nil-err editorDoneMsg", msg)
	}
	gotArg, err := os.ReadFile(argOut)
	if err != nil {
		t.Fatalf("read captured arg: %v", err)
	}
	if string(gotArg) != st.SettingsPath() {
		t.Fatalf("editor opened %q, want Store.SettingsPath() %q", string(gotArg), st.SettingsPath())
	}
	gotOut, err := os.ReadFile(outFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gotOut), "stderr-to-out") {
		t.Fatalf("editor stderr did not go to out file: %q", string(gotOut))
	}
}

type asyncEditorBackend struct {
	*fakeBackend
	sshReadyCalls atomic.Int32
	loadCalls     atomic.Int32
	opened        atomic.Int32
}

func (b *asyncEditorBackend) LoadSettings() (client.Settings, string) {
	b.loadCalls.Add(1)
	return client.DefaultSettings(), ""
}

func (b *asyncEditorBackend) SSHConfigReady() bool {
	b.sshReadyCalls.Add(1)
	return true
}

func (b *asyncEditorBackend) SetupSSHConfig(context.Context) error { return nil }

func (b *asyncEditorBackend) OpenSessionInEditor(_ context.Context, _ client.Host, _ client.Session, _ string) (client.OpenEditorResult, error) {
	b.opened.Add(1)
	return client.OpenEditorResult{Editor: "code"}, nil
}

func TestOpenInEditorAndRefreshSettingsDoNoSyncIOInUpdate(t *testing.T) {
	base := newFakeBackend()
	base.hosts = []client.Host{{Name: "box", SSH: "dev@box"}}
	base.state["box"] = &fakeHost{
		sessions: []client.Session{{ID: "s1", Name: "work", State: api.StateWorking, Alive: true}},
	}
	be := &asyncEditorBackend{fakeBackend: base}
	hs := newModelHarness(t, New(context.Background(), be, Options{Now: func() time.Time { return now }}), base)
	hs.key("enter")

	beforeSSH := be.sshReadyCalls.Load()
	beforeLoad := be.loadCalls.Load()

	// Calling Update synchronously must NOT invoke SSHConfigReady or LoadSettings on the UI loop.
	_, cmd := hs.m.Update(tea.KeyPressMsg{Code: 'o', Text: "o"})
	if cmd == nil {
		t.Fatal("openInEditor returned nil cmd")
	}
	if be.sshReadyCalls.Load() != beforeSSH {
		t.Fatal("SSHConfigReady ran synchronously inside Update")
	}
	if be.loadCalls.Load() != beforeLoad {
		t.Fatal("LoadSettings ran synchronously inside Update")
	}

	// Executing the returned async cmd performs preflight and launches editor.
	hs.do(cmd)
	if be.sshReadyCalls.Load() != beforeSSH+1 || be.opened.Load() != 1 {
		t.Fatalf("after async cmd: sshReady=%d opened=%d, want %d and 1", be.sshReadyCalls.Load(), be.opened.Load(), beforeSSH+1)
	}
}
