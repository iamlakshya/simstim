package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/wall/process"
)

// TestStdioNetConnCloseUnblocksOpenReader verifies that closing stdioNetConn
// immediately unblocks a Read on an open pipe (Agy #1 / Codex #8).
func TestStdioNetConnCloseUnblocksOpenReader(t *testing.T) {
	pr, pw := io.Pipe()
	t.Cleanup(func() {
		_ = pw.Close()
		_ = pr.Close()
	})
	var out bytes.Buffer
	conn := newStdioNetConn(bufio.NewReader(pr), &out)

	readErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 16)
		_, err := conn.Read(buf)
		readErr <- err
	}()

	time.Sleep(20 * time.Millisecond)
	if err := conn.Close(); err != nil {
		t.Fatalf("conn.Close: %v", err)
	}
	select {
	case err := <-readErr:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Read after Close = %v, want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stdioNetConn.Read stayed blocked after Close")
	}
	if _, err := conn.Write([]byte("late")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write after Close = %v, want net.ErrClosed", err)
	}
}

type fakeStoppedSFTPSandbox struct {
	guestCloseAfter time.Duration
}

func (f *fakeStoppedSFTPSandbox) Start(ctx context.Context) (net.Conn, error) {
	supConn, guestConn := net.Pipe()
	bgCtx := context.WithoutCancel(ctx)
	go func() {
		sess := link.New(guestConn, link.Guest, link.Options{})
		defer func() { _ = sess.Close() }()
		st, err := sess.Accept(bgCtx)
		if err != nil {
			return
		}
		if f.guestCloseAfter > 0 {
			time.Sleep(f.guestCloseAfter)
		}
		_ = st.Close()
	}()
	return supConn, nil
}
func (*fakeStoppedSFTPSandbox) Stop(context.Context, time.Duration) error { return nil }
func (*fakeStoppedSFTPSandbox) Kill() error                               { return nil }
func (*fakeStoppedSFTPSandbox) Destroy() error                            { return nil }
func (*fakeStoppedSFTPSandbox) Wait() Exit                                { return Exit{} }

// TestServeStoppedSFTPUnblocksWhenGuestClosesWithOpenStdin verifies that
// ServeStoppedSFTP tears down cliLink and returns even if client stdin stays
// open after the guest SFTP stream closes.
func TestServeStoppedSFTPUnblocksWhenGuestClosesWithOpenStdin(t *testing.T) {
	home := testhome.TempDir(t, "stps-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	const id = "stps2345"
	now := time.Now().UTC()
	m := &host.Manifest{
		Schema:    1,
		ID:        id,
		Name:      "stopped-sftp",
		CreatedAt: now,
		Agent:     host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:       home,
		Status:    host.Status{State: host.StateStopped, Since: now},
		Wall: &host.WallRecord{
			Level:  "process",
			Driver: "plain",
		},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(paths.SessionDir(id)) })

	prevFactory := BundleSandboxFactory
	BundleSandboxFactory = func(_ *host.Manifest, _ string) (Sandbox, error) {
		return &fakeStoppedSFTPSandbox{guestCloseAfter: 20 * time.Millisecond}, nil
	}
	t.Cleanup(func() { BundleSandboxFactory = prevFactory })

	// Create a live client bridge link over an io.Pipe whose writer we leave
	// open after the guest closes its SFTP stream.
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	t.Cleanup(func() {
		_ = c2sW.Close()
		_ = c2sR.Close()
		_ = s2cW.Close()
		_ = s2cR.Close()
	})

	// Run a minimal client link peer that accepts the SFTP stream and does NOT
	// close c2sW when done (simulating a half-open / stalled client stdin).
	cliPeerDone := make(chan struct{})
	go func() {
		defer close(cliPeerDone)
		peer := link.New(newStdioNetConn(bufio.NewReader(s2cR), c2sW), link.Guest, link.Options{
			AllowVersionMismatch: true,
			MaxSupervisorStreams: 4,
			MaxGuestStreams:      1,
		})
		defer func() { _ = peer.Close() }()
		st, err := peer.Accept(context.Background())
		if err != nil {
			return
		}
		// Read until guest EOF, then close stream while leaving c2sW open.
		_, _ = io.Copy(io.Discard, st)
		_ = st.Close()
	}()

	done := make(chan bool, 1)
	go func() {
		done <- ServeStoppedSFTP(m, 1, bufio.NewReader(c2sR), s2cW, func(proto.Response) error {
			return nil
		})
	}()

	select {
	case ok := <-done:
		if !ok {
			t.Fatal("ServeStoppedSFTP returned false, want true")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ServeStoppedSFTP hung on cliLink.Close with open stdin")
	}
}

type fakeStoppedBundleSandbox struct {
	runDir string
	done   chan struct{}
}

func (f *fakeStoppedBundleSandbox) Start(context.Context) (net.Conn, error) {
	supConn, guestConn := net.Pipe()
	f.done = make(chan struct{})
	go func() { //nolint:contextcheck // guest.RunConn takes no context
		_ = guest.RunConn(guestConn, f.runDir)
		_ = guestConn.Close()
		close(f.done)
	}()
	return supConn, nil
}
func (*fakeStoppedBundleSandbox) Stop(context.Context, time.Duration) error { return nil }
func (*fakeStoppedBundleSandbox) Kill() error                               { return nil }
func (*fakeStoppedBundleSandbox) Destroy() error                            { return nil }
func (f *fakeStoppedBundleSandbox) Wait() Exit {
	if f.done != nil {
		<-f.done
	}
	return Exit{}
}

// TestPullBundleStoppedChildUsesPrimarySandbox verifies that PullBundle on a
// stopped child session locks, loads, and boots the primary sandbox (SandboxOf)
// and rejects a manifest whose reloaded primary has Wall == nil without
// panicking (Agy #5 / Codex #2).
func TestPullBundleStoppedChildUsesPrimarySandbox(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	home := testhome.TempDir(t, "pchi-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	work := filepath.Join(home, "repo")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), "git", append([]string{"-C", work}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(work, "a.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "a.txt")
	runGit("commit", "-q", "-m", "initial")

	const primaryID = "pchi2345"
	const childID = "cchi2345"
	now := time.Now().UTC()
	primary := &host.Manifest{
		Schema:    1,
		ID:        primaryID,
		Name:      "primary-repo",
		CreatedAt: now,
		Agent:     host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:       work,
		Status:    host.Status{State: host.StateStopped, Since: now},
		Wall: &host.WallRecord{
			Level:          "process",
			Driver:         "plain",
			WorkspaceHost:  work,
			WorkspaceGuest: work,
		},
	}
	childWall := *primary.Wall
	child := &host.Manifest{
		Schema:    1,
		ID:        childID,
		Name:      "child-repo",
		SandboxOf: primaryID,
		CreatedAt: now,
		Agent:     host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:       work,
		Status:    host.Status{State: host.StateStopped, Since: now},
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

	var bootedID string
	prevFactory := BundleSandboxFactory
	BundleSandboxFactory = func(m *host.Manifest, tmpDir string) (Sandbox, error) {
		bootedID = m.ID
		return &fakeStoppedBundleSandbox{runDir: filepath.Join(tmpDir, "guest")}, nil
	}
	t.Cleanup(func() { BundleSandboxFactory = prevFactory })

	var out bytes.Buffer
	if err := PullBundle(child, api.PullBundleArgs{ProbeOnly: true}, &out); err != nil {
		t.Fatalf("PullBundle(stopped child): %v", err)
	}
	if bootedID != primaryID {
		t.Fatalf("stopped bundle sandbox booted manifest ID %q, want primary %q", bootedID, primaryID)
	}
	var hdr api.PullBundleHeader
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &hdr); err != nil {
		t.Fatalf("decode PullBundleHeader: %v (raw=%q)", err, out.String())
	}
	if hdr.Error != nil {
		t.Fatalf("unexpected pull error: %+v", hdr.Error)
	}
	if hdr.Head == "" || hdr.Repo == nil || hdr.Repo.Branch != "main" {
		t.Fatalf("unexpected header: %+v", hdr)
	}
	auditBytes, err := os.ReadFile(paths.AuditLog(primaryID))
	if err != nil || !strings.Contains(string(auditBytes), `"session":"`+childID+`"`) {
		t.Fatalf("primary audit.jsonl missing child session %q: (%q, %v)", childID, auditBytes, err)
	}

	// Reloaded primary with Wall == nil must return structured bad_request instead of panicking.
	primary.Wall = nil
	if err := primary.Save(); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := PullBundle(child, api.PullBundleArgs{ProbeOnly: true}, &out); err != nil {
		t.Fatalf("PullBundle(reloaded Wall==nil): %v", err)
	}
	hdr = api.PullBundleHeader{}
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &hdr); err != nil {
		t.Fatalf("decode error header: %v", err)
	}
	if hdr.Error == nil || hdr.Error.Code != "bad_request" {
		t.Fatalf("reloaded Wall==nil header = %+v, want bad_request", hdr)
	}
}

// TestStoppedWorkspacePathsFallbackWorkspaceGuest verifies that when
// Wall.WorkspaceGuest is empty, stopped bundle sandboxes fall back to
// process.WorkspaceGuestPath(wsHost) matching NewProcessSandbox (Agy #14).
func TestStoppedWorkspacePathsFallbackWorkspaceGuest(t *testing.T) {
	home := testhome.TempDir(t, "wlay-")
	wsHost := filepath.Join(home, "my project")
	m := &host.Manifest{
		ID:  "wlay2345",
		Cwd: wsHost,
		Wall: &host.WallRecord{
			Level:         "process",
			Driver:        "process",
			WorkspaceHost: wsHost,
		},
	}
	gotHost, gotGuest := stoppedWorkspacePaths(m)
	wantGuest := process.WorkspaceGuestPath(wsHost)
	if gotHost != wsHost || gotGuest != wantGuest {
		t.Fatalf("stoppedWorkspacePaths = (%q, %q), want (%q, %q)", gotHost, gotGuest, wsHost, wantGuest)
	}
}
