package tui

import (
	"context"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/sshconfig"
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
