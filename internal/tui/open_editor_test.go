package tui

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/sshconfig"
	"github.com/iamlakshya/simstim/internal/engine"
)

func (b *fakeBackend) SSHConfigReady() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return !b.sshConfigMissing
}

func (b *fakeBackend) SetupSSHConfig(context.Context) error {
	b.record("setup-ssh-config")
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.setupSSHErr != nil {
		return b.setupSSHErr
	}
	b.sshConfigMissing = false
	return nil
}

func (b *fakeBackend) OpenSessionInEditor(_ context.Context, host client.Host, s client.Session, editor string) (client.OpenEditorResult, error) {
	b.record("open-editor %s/%s editor=%s", host.Name, s.ID, editor)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.openEditorErr != nil {
		return client.OpenEditorResult{}, b.openEditorErr
	}
	res := b.openEditorRes
	if res.Editor == "" {
		res.Editor = editor
		if res.Editor == "" {
			res.Editor = client.EditorCode
		}
	}
	if res.SSHHost == "" {
		res.SSHHost = s.ID + "." + host.Name + "." + brand.Name
	}
	if res.Workspace == "" {
		res.Workspace = client.EditorWorkspace(s)
	}
	return res, nil
}

func TestOpenInEditorKeyReadyAndNotice(t *testing.T) {
	hs := sessions(t, 80, 24)
	hs.be.openEditorRes = client.OpenEditorResult{
		Editor: client.EditorCursor,
		Notice: sshconfig.TrustNotice,
	}

	hs.key("o")
	if !containsCall(hs.be, "open-editor atlas-dev/s4 editor=") {
		t.Fatalf("calls = %v", hs.be.callList())
	}
	hasToast(t, hs.m, "Opened auth-refactor on atlas-dev in cursor.")
	hasToast(t, hs.m, "Remote editor extensions can run commands on this laptop; use restricted mode for untrusted repositories.")
}

func TestOpenInEditorPromptsWhenSSHConfigMissing(t *testing.T) {
	hs := sessions(t, 80, 24)
	hs.be.sshConfigMissing = true

	// Pressing o opens a confirmation modal instead of modifying ~/.ssh immediately.
	hs.key("o")
	c, ok := hs.m.modal.(*confirm)
	if !ok || c.title != "Set up SSH for editors?" {
		t.Fatalf("modal = %T (%+v), want confirm Set up SSH for editors?", hs.m.modal, hs.m.modal)
	}
	if containsCall(hs.be, "setup-ssh-config") || containsCall(hs.be, "open-editor") {
		t.Fatalf("ran setup or open before confirmation: %v", hs.be.callList())
	}

	// Esc cancels cleanly.
	hs.key("esc")
	if hs.m.modal != nil {
		t.Fatal("esc did not close confirm modal")
	}

	// Pressing o then Enter runs SetupSSHConfig and opens the editor.
	hs.key("o")
	hs.key("enter")
	if !containsCall(hs.be, "setup-ssh-config") {
		t.Fatalf("confirm did not call setup-ssh-config: %v", hs.be.callList())
	}
	if !containsCall(hs.be, "open-editor atlas-dev/s4 editor=") {
		t.Fatalf("confirm did not call open-editor: %v", hs.be.callList())
	}
	hasToast(t, hs.m, "Opened auth-refactor on atlas-dev in code.")
}

func TestOpenInEditorErrorAndEndedSession(t *testing.T) {
	hs := sessions(t, 80, 24)
	hs.be.openEditorErr = &client.UserError{
		Msg:  "no supported editor found",
		Hint: "Install VS Code.",
		Code: "no_editor",
	}
	hs.key("o")
	hasToast(t, hs.m, "No supported editor found.")

	// On an ended session, o is unavailable and does not call the backend.
	eh := endedLab(t, 80, 24)
	eh.key("o")
	if containsCall(eh.be, "open-editor") {
		t.Fatalf("opened editor for ended session: %v", eh.be.callList())
	}
	hasToast(t, eh.m, "Not available: the agent has ended.")
}

func TestDemoBackendOpenInEditorSafe(t *testing.T) {
	be := newDemoBackend(false)
	if !be.SSHConfigReady() {
		t.Fatal("demo SSHConfigReady = false, want true")
	}
	res, err := be.OpenSessionInEditor(context.Background(), client.Host{Name: "homelab"}, client.Session{ID: "k2v7m4qa", Cwd: "/home/me/src/app"}, "")
	if err != nil || res.Editor != client.EditorCode || !strings.HasPrefix(res.SSHHost, "k2v7m4qa.homelab.") {
		t.Fatalf("demo OpenSessionInEditor = (%+v, %v)", res, err)
	}
}

func TestOpenEditorRealBackendUsesInjectedStoreHome(t *testing.T) {
	emptyHome := t.TempDir()
	t.Setenv("HOME", emptyHome)

	storeHome := t.TempDir()
	sshDir := filepath.Join(storeHome, ".ssh")
	brandDir := filepath.Join(sshDir, brand.Name)
	if err := os.MkdirAll(brandDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(brandDir, "config"), []byte("# test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(brandDir, "known_hosts"), []byte("# test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(sshconfig.IncludeLine()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	st := client.NewStore(client.Roots{
		ConfigDir: filepath.Join(storeHome, ".config", brand.Name),
		StateDir:  filepath.Join(storeHome, ".local", "state", brand.Name),
		HomeDir:   storeHome,
	})
	be := realBackend{engine: engine.New(engine.Deps{Store: st})}
	if !be.SSHConfigReady() {
		t.Fatal("realBackend.SSHConfigReady() = false, want true from Store.HomeDir")
	}
}

func TestOpenEditorStalePreflightDoesNotClobberModalOrOlderOp(t *testing.T) {
	hs := sessions(t, 80, 24)
	hs.be.sshConfigMissing = true

	// Start preflight, then open a wizard before the preflight message arrives.
	cmd := hs.m.openInEditor()
	if cmd == nil {
		t.Fatal("openInEditor returned nil cmd")
	}
	wz := newWizard()
	hs.m.modal = wz
	msg := cmd()
	hs.send(msg)
	if hs.m.modal != wz {
		t.Fatalf("late editorPreflightMsg overwrote active wizard modal: got %T", hs.m.modal)
	}

	// An older preflight op is ignored once a newer openInEditor call started.
	hs.m.modal = nil
	oldCmd := hs.m.openInEditor()
	oldMsg := oldCmd()
	_ = hs.m.openInEditor() // bumps editorOp
	hs.send(oldMsg)
	if hs.m.modal != nil {
		t.Fatalf("stale editorPreflightMsg opened modal %T after newer op started", hs.m.modal)
	}
}
