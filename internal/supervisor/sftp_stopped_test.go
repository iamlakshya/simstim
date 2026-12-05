package supervisor_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supervisor"
)

func TestServeStoppedSFTPPullsPersistedConversationAndLeavesSessionStopped(t *testing.T) {
	th := hosttest.New(t)
	h, _ := th.ClientHost("box")

	guestHome := filepath.Join(th.Home, "guest-home")
	projectDir := filepath.Join(th.Home, "my-project")
	if err := os.MkdirAll(projectDir, 0o700); err != nil {
		t.Fatal(err)
	}
	canonProject := client.CanonicalFolder(projectDir)
	slug := agents.ConversationSlug(canonProject)
	remoteConvDir := filepath.Join(guestHome, ".claude", "projects", slug)
	if err := os.MkdirAll(remoteConvDir, 0o700); err != nil {
		t.Fatal(err)
	}
	wantTranscript := `{"type":"user","text":"hello"}` + "\n" + `{"type":"assistant","text":"world"}` + "\n"
	if err := os.WriteFile(filepath.Join(remoteConvDir, "turn.jsonl"), []byte(wantTranscript), 0o600); err != nil {
		t.Fatal(err)
	}

	const id = "wstp2345"
	now := time.Now().UTC()
	m := &host.Manifest{
		Schema:    1,
		ID:        id,
		Name:      "my-project",
		CreatedAt: now,
		Agent:     host.AgentInfo{Kind: "claude", Argv: []string{"claude", "--continue"}},
		Cwd:       canonProject,
		Env:       []string{"HOME=" + guestHome, "PATH=" + os.Getenv("PATH"), "TERM=xterm-256color"},
		Term:      host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
		Run:       host.Runtime{Socket: paths.Socket(id), BootID: host.BootID()},
		Status:    host.Status{State: host.StateStopped, Since: now, Source: "user", Reason: "stopped"},
		Wall: &host.WallRecord{
			Level:          "process",
			Driver:         "plain",
			GuestHome:      guestHome,
			WorkspaceHost:  projectDir,
			WorkspaceGuest: canonProject,
			StateDirs:      []string{".claude/projects"},
		},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(paths.SessionDir(id)) })

	var factoryCalls int
	prevFactory := supervisor.BundleSandboxFactory
	supervisor.BundleSandboxFactory = func(_ *host.Manifest, tmpDir string) (supervisor.Sandbox, error) {
		factoryCalls++
		return &inProcSandbox{runDir: filepath.Join(tmpDir, "guest")}, nil
	}
	t.Cleanup(func() { supervisor.BundleSandboxFactory = prevFactory })

	sess := &client.Session{
		ID:    id,
		Name:  "my-project",
		Agent: "claude",
		Cwd:   canonProject,
		Alive: false,
		State: "stopped",
		Wall: &api.WallInfo{
			Level:          api.LevelProcess,
			GuestHome:      guestHome,
			WorkspaceGuest: canonProject,
		},
	}

	laptopHome := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Bridge advertises FeatureContinue.
	conn, err := client.Dial(ctx, h, false)
	if err != nil {
		t.Fatalf("client.Dial: %v", err)
	}
	if !conn.HasFeature(api.FeatureContinue) {
		t.Fatalf("bridge missing feature %q", api.FeatureContinue)
	}
	conn.Close()

	// 2. Probe and pull conversation from the stopped walled session.
	probe, err := client.ProbeSessionConversation(ctx, h, sess, canonProject, laptopHome)
	if err != nil {
		t.Fatalf("ProbeSessionConversation (stopped): %v", err)
	}
	if probe.TotalFiles != 1 || probe.NewFiles != 1 {
		t.Fatalf("probe = %+v, want TotalFiles=1 NewFiles=1", probe)
	}
	res, err := client.PullSessionConversation(ctx, h, sess, canonProject, client.PullConversationOptions{
		HomeDir: laptopHome,
	})
	if err != nil {
		t.Fatalf("PullSessionConversation (stopped): %v", err)
	}
	if res.Files != 1 {
		t.Fatalf("pull res = %+v, want Files=1", res)
	}
	if factoryCalls != 2 {
		t.Errorf("BundleSandboxFactory calls = %d, want 2 (probe + pull)", factoryCalls)
	}

	pulledPath := filepath.Join(laptopHome, ".claude", "projects", slug, "turn.jsonl")
	got, err := os.ReadFile(pulledPath)
	if err != nil || string(got) != wantTranscript {
		t.Fatalf("pulled transcript = (%q, %v), want %q", got, err, wantTranscript)
	}

	// 3. Session must remain stopped with no live socket left behind.
	after, err := host.LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status.State != host.StateStopped {
		t.Fatalf("session state = %q, want %q", after.Status.State, host.StateStopped)
	}
	if _, err := os.Stat(paths.Socket(id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stopped SFTP left session socket behind (stat err=%v)", err)
	}

	// 4. Audit log must record sftp_stopped.
	auditBytes, err := os.ReadFile(paths.AuditLog(id))
	if err != nil {
		t.Fatalf("read audit.jsonl: %v", err)
	}
	if !strings.Contains(string(auditBytes), `"event":"sftp_stopped"`) {
		t.Errorf("audit.jsonl missing sftp_stopped:\n%s", auditBytes)
	}
}

func TestServeStoppedSFTPChildSessionUsesPrimarySandbox(t *testing.T) {
	th := hosttest.New(t)
	h, _ := th.ClientHost("box")

	guestHome := filepath.Join(th.Home, "child-guest-home")
	projectDir := filepath.Join(th.Home, "child-project")
	if err := os.MkdirAll(projectDir, 0o700); err != nil {
		t.Fatal(err)
	}
	canonProject := client.CanonicalFolder(projectDir)
	slug := agents.ConversationSlug(canonProject)
	remoteConvDir := filepath.Join(guestHome, ".claude", "projects", slug)
	if err := os.MkdirAll(remoteConvDir, 0o700); err != nil {
		t.Fatal(err)
	}
	wantTranscript := `{"type":"user","text":"from child"}` + "\n"
	if err := os.WriteFile(filepath.Join(remoteConvDir, "child.jsonl"), []byte(wantTranscript), 0o600); err != nil {
		t.Fatal(err)
	}

	const primaryID = "wpri2345"
	const childID = "wchd2345"
	now := time.Now().UTC()
	primary := &host.Manifest{
		Schema:    1,
		ID:        primaryID,
		Name:      "primary-proj",
		CreatedAt: now,
		Agent:     host.AgentInfo{Kind: "claude", Argv: []string{"claude"}},
		Cwd:       canonProject,
		Env:       []string{"HOME=" + guestHome, "PATH=" + os.Getenv("PATH"), "TERM=xterm-256color"},
		Term:      host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
		Run:       host.Runtime{Socket: paths.Socket(primaryID), BootID: host.BootID()},
		Status:    host.Status{State: host.StateStopped, Since: now, Source: "user", Reason: "stopped"},
		Wall: &host.WallRecord{
			Level:          "process",
			Driver:         "plain",
			GuestHome:      guestHome,
			WorkspaceHost:  projectDir,
			WorkspaceGuest: canonProject,
			StateDirs:      []string{".claude/projects"},
		},
	}
	childWall := *primary.Wall
	child := &host.Manifest{
		Schema:    1,
		ID:        childID,
		Name:      "child-proj",
		SandboxOf: primaryID,
		CreatedAt: now,
		Agent:     host.AgentInfo{Kind: "claude", Argv: []string{"claude", "--continue"}},
		Cwd:       canonProject,
		Env:       []string{"HOME=" + guestHome, "PATH=" + os.Getenv("PATH"), "TERM=xterm-256color"},
		Term:      host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
		Run:       host.Runtime{Socket: paths.Socket(childID), BootID: host.BootID()},
		Status:    host.Status{State: host.StateStopped, Since: now, Source: "user", Reason: "stopped"},
		Wall:      &childWall,
	}
	if err := primary.Save(); err != nil {
		t.Fatal(err)
	}
	if err := child.Save(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(paths.SessionDir(childID))
		_ = os.RemoveAll(paths.SessionDir(primaryID))
	})

	var factoryCalls int
	var gotManifestID string
	prevFactory := supervisor.BundleSandboxFactory
	supervisor.BundleSandboxFactory = func(m *host.Manifest, tmpDir string) (supervisor.Sandbox, error) {
		factoryCalls++
		gotManifestID = m.ID
		return &inProcSandbox{runDir: filepath.Join(tmpDir, "guest")}, nil
	}
	t.Cleanup(func() { supervisor.BundleSandboxFactory = prevFactory })

	sess := &client.Session{
		ID:        childID,
		Name:      "child-proj",
		SandboxOf: primaryID,
		Agent:     "claude",
		Cwd:       canonProject,
		Alive:     false,
		State:     "stopped",
		Wall: &api.WallInfo{
			Level:          api.LevelProcess,
			GuestHome:      guestHome,
			WorkspaceGuest: canonProject,
		},
	}

	laptopHome := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Opening one SFTP handle and running both probe and pull boots the
	// primary sandbox only once.
	sc, closer, err := client.OpenSessionSFTPForRead(ctx, h, sess)
	if err != nil {
		t.Fatalf("OpenSessionSFTPForRead(child): %v", err)
	}
	defer closer.Close()
	probe, err := client.ProbeSessionConversationOn(sc, sess, canonProject, laptopHome)
	if err != nil {
		t.Fatalf("ProbeSessionConversationOn(child): %v", err)
	}
	if probe.TotalFiles != 1 || probe.NewFiles != 1 {
		t.Fatalf("child probe = %+v, want TotalFiles=1 NewFiles=1", probe)
	}
	res, err := client.PullSessionConversationOn(sc, sess, canonProject, client.PullConversationOptions{
		HomeDir: laptopHome,
	})
	if err != nil {
		t.Fatalf("PullSessionConversationOn(child): %v", err)
	}
	if res.Files != 1 {
		t.Fatalf("child pull res = %+v, want Files=1", res)
	}
	if factoryCalls != 1 || gotManifestID != primaryID {
		t.Errorf("BundleSandboxFactory calls=%d manifestID=%q, want 1 and %q", factoryCalls, gotManifestID, primaryID)
	}

	pulledPath := filepath.Join(laptopHome, ".claude", "projects", slug, "child.jsonl")
	got, err := os.ReadFile(pulledPath)
	if err != nil || string(got) != wantTranscript {
		t.Fatalf("pulled child transcript = (%q, %v), want %q", got, err, wantTranscript)
	}

	auditBytes, err := os.ReadFile(paths.AuditLog(primaryID))
	if err != nil || !strings.Contains(string(auditBytes), `"event":"sftp_stopped"`) {
		t.Fatalf("primary audit.jsonl = (%q, %v), want sftp_stopped", auditBytes, err)
	}
	if _, err := os.Stat(paths.Socket(primaryID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("primary socket exists after stopped child SFTP: %v", err)
	}
}
