package cli

import (
	"context"
	"encoding/binary"
	"errors"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
)

func TestCPCommandEndToEnd(t *testing.T) {
	th := newTestHost(t)
	th.h.Install(client.HelperVersion(), "")

	work := filepath.Join(th.h.Home, "workspace")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "hello.txt"), []byte("from-session\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, ".envrc"), []byte("export BAD=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	okSaid(t, "new", "box", "--detach", "--wall", "none", "--downgrade", "--name", "work", "--dir", work, "--", "sleep", "60")

	localDir := filepath.Join(th.h.Root, "laptop")
	if err := os.MkdirAll(localDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Copy out a plain file.
	out := okSaid(t, "cp", "box/work:hello.txt", localDir)
	if !strings.Contains(out, "Copied 1 file") {
		t.Errorf("cp out = %q", out)
	}
	b, err := os.ReadFile(filepath.Join(localDir, "hello.txt"))
	if err != nil || string(b) != "from-session\n" {
		t.Fatalf("copied file = %q, %v", b, err)
	}

	// Copy out a flagged file fails without --allow-flagged (input off), succeeds with it.
	fails(t, "flagged files", "cp", "--no-input", "box/work:.envrc", localDir)
	okSaid(t, "cp", "--allow-flagged", "box/work:.envrc", localDir)

	// Copy in a local file.
	up := filepath.Join(localDir, "upload.txt")
	if err := os.WriteFile(up, []byte("from-laptop\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out = okSaid(t, "cp", up, "box/work:upload.txt")
	if !strings.Contains(out, "Copied 1 file") {
		t.Errorf("cp in = %q", out)
	}
	got, err := os.ReadFile(filepath.Join(work, "upload.txt"))
	if err != nil || string(got) != "from-laptop\n" {
		t.Fatalf("uploaded file = %q, %v", got, err)
	}

	// Usage error when neither or both sides are remote.
	fails(t, "one side of cp must be", "cp", "a.txt", "b.txt")

	// sandbox.cp_max in config.toml caps both copy-out and copy-in with cp_too_big.
	bigRemote := filepath.Join(work, "big.bin")
	if err := os.WriteFile(bigRemote, make([]byte, 2048), 0o644); err != nil {
		t.Fatal(err)
	}
	bigLocal := filepath.Join(localDir, "big-in.bin")
	if err := os.WriteFile(bigLocal, make([]byte, 2048), 0o644); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(client.ConfigDir(), "config.toml")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte("[sandbox]\ncp_max = \"1K\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fails(t, "cp copies at most", "cp", "box/work:big.bin", localDir)
	fails(t, "cp copies at most", "cp", bigLocal, "box/work:big-in.bin")
	// Files under sandbox.cp_max still copy cleanly.
	okSaid(t, "cp", "-f", "box/work:hello.txt", localDir)

	// Invalid sandbox.cp_max fails before opening a session.
	if err := os.WriteFile(cfgPath, []byte("[sandbox]\ncp_max = \"bogus\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fails(t, "sandbox.cp_max", "cp", "box/work:hello.txt", localDir)

	// Another sandbox size that does not parse stops cp too: the cap never
	// falls back to a default without a word.
	if err := os.WriteFile(cfgPath, []byte("[sandbox]\ncopy_max = \"bogus\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fails(t, "sandbox.copy_max", "cp", "box/work:hello.txt", localDir)
}

func TestCPPackagesNeverImportTar(t *testing.T) {
	fset := token.NewFileSet()
	files := []string{
		"cp.go",
		filepath.Join("..", "guest", "sftp.go"),
		filepath.Join("..", "host", "sftp.go"),
		filepath.Join("..", "supervisor", "stream.go"),
	}
	for _, file := range files {
		f, err := parser.ParseFile(fset, file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		for _, imp := range f.Imports {
			if strings.Trim(imp.Path.Value, `"`) == "archive/tar" {
				t.Errorf("%s imports archive/tar, which spec 21.1 forbids", file)
			}
		}
	}
}

func TestSSHConfigCommandLifecycle(t *testing.T) {
	h := hosttest.New(t)
	// Put a stub ssh in PATH that rejects probe$x (simulating OpenSSH 9.6+).
	h.Script("ssh", "#!/bin/sh\nfor a in \"$@\"; do case \"$a\" in *'$'*) exit 255 ;; esac; done\nexit 0\n")
	t.Setenv("PATH", filepath.Join(h.Root, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))

	out := okSaid(t, "ssh-config", "--yes")
	if !strings.Contains(out, "Wrote ") || !strings.Contains(out, "Added Include ~/.ssh/"+brand.Name+"/config") {
		t.Errorf("ssh-config --yes = %q", out)
	}
	userCfg, err := os.ReadFile(filepath.Join(h.Home, ".ssh", "config"))
	if err != nil || !strings.Contains(string(userCfg), "Include ~/.ssh/"+brand.Name+"/config") {
		t.Fatalf("~/.ssh/config = %q, %v", userCfg, err)
	}
	out = okSaid(t, "ssh-config", "--remove")
	if !strings.Contains(out, "Removed SSH configuration") {
		t.Errorf("ssh-config --remove = %q", out)
	}
}

func TestSSHProxyWakesStoppedSessionAndBadges(t *testing.T) {
	th := newTestHost(t)
	th.h.Install(client.HelperVersion(), "")

	okSaid(t, "new", "box", "--detach", "--wall", "none", "--downgrade", "--name", "nap", "--", "sleep", "60")
	okSaid(t, "stop", "box/nap")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := &cobra.Command{Use: "ssh-proxy"}
	cmd.SetContext(ctx)

	s, hasSSHOpen, err := resolveAndWakeSSHProxy(cmd, th.ch, "nap")
	if err != nil {
		t.Fatalf("resolveAndWakeSSHProxy(stopped): %v", err)
	}
	if !hasSSHOpen {
		t.Error("hasSSHOpen = false, want true")
	}
	if s.State == api.StateStopped || !s.Alive {
		t.Fatalf("woken session state=%q alive=%v, want running", s.State, s.Alive)
	}
	if s.Wall == nil || api.IsWalled(s.Wall) {
		t.Fatalf("downgraded unwalled session wall = %+v, want non-nil unwalled WallInfo", s.Wall)
	}

	// Verify ssh-proxy routes a downgraded unwalled session (s.Wall != nil,
	// api.IsWalled == false) to the unwalled backend without calling walled
	// ssh.open presence or walled bridge streams.
	backend, cleanup, err := openSSHProxyBackend(cmd, "nap.box."+brand.Name)
	if err != nil {
		t.Fatalf("openSSHProxyBackend(downgraded unwalled): %v", err)
	}
	defer cleanup()
	if backend.Walled {
		t.Fatal("backend.Walled = true for downgraded unwalled session, want false")
	}
	es, err := backend.StartExec(ctx, api.SSHExecArgs{Command: "echo unwalled-ok"})
	if err != nil {
		t.Fatalf("backend.StartExec(downgraded unwalled): %v", err)
	}
	outBytes, _ := io.ReadAll(es.Stdout())
	code, werr := es.Wait()
	_ = es.Close()
	if werr != nil || code != 0 || strings.TrimSpace(string(outBytes)) != "unwalled-ok" {
		t.Fatalf("downgraded unwalled exec = %q (code=%d err=%v), want unwalled-ok/0", string(outBytes), code, werr)
	}

	// Verify ls state label and show details surface open SSH connections and
	// preserve the P2.10 downgrade "!" badge alongside "ssh".
	withSSH := client.Session{
		ID:             s.ID,
		Name:           "nap",
		Agent:          "shell",
		Cwd:            "/work",
		State:          api.StateWorking,
		Alive:          true,
		SSHConnections: 2,
	}
	if got := stateLabel(withSSH); got != "working [ssh]" {
		t.Errorf("stateLabel(withSSH) = %q, want %q", got, "working [ssh]")
	}
	if desc := describeSession("box", withSSH); !strings.Contains(desc, "SSH") || !strings.Contains(desc, "2 open") {
		t.Errorf("describeSession(withSSH) missing SSH line:\n%s", desc)
	}
	if got := sessionObject("box", withSSH).SSHConnections; got != 2 {
		t.Errorf("sessionObject(withSSH).SSHConnections = %d, want 2", got)
	}
	if got := mapSessionEntry(withSSH).SSHConnections; got != 2 {
		t.Errorf("mapSessionEntry(withSSH).SSHConnections = %d, want 2", got)
	}
	withSSH.Wall = &api.WallInfo{Level: api.LevelNone, DowngradedFrom: api.LevelProcess}
	if got := stateLabel(withSSH); got != "working [!, ssh]" {
		t.Errorf("stateLabel(downgraded+ssh) = %q, want %q", got, "working [!, ssh]")
	}
	withSSH.SSHConnections = 0
	if got := stateLabel(withSSH); got != "working [!]" {
		t.Errorf("stateLabel(downgraded only) = %q, want %q", got, "working [!]")
	}
	withSSH.Wall = nil
	if got := stateLabel(withSSH); got != "working" {
		t.Errorf("stateLabel(no SSH) = %q, want %q", got, "working")
	}
}

type stalledSFTPCloser struct {
	calls atomic.Int32
	once  sync.Once
	fn    func()
}

func (c *stalledSFTPCloser) Close() error {
	c.calls.Add(1)
	c.once.Do(c.fn)
	return nil
}

func newStalledSFTPClient(t *testing.T) (*sftp.Client, *stalledSFTPCloser) {
	t.Helper()
	sr, sw := io.Pipe()
	or, ow := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		var hdr [4]byte
		if _, err := io.ReadFull(sr, hdr[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(hdr[:])
		if _, err := io.CopyN(io.Discard, sr, int64(n)); err != nil {
			return
		}
		_, _ = ow.Write([]byte{0, 0, 0, 5, 2, 0, 0, 0, 3})
		_, _ = io.Copy(io.Discard, sr)
	}()
	sc, err := sftp.NewClientPipe(or, sw)
	if err != nil {
		_ = sw.Close()
		_ = ow.Close()
		t.Fatalf("sftp.NewClientPipe: %v", err)
	}
	cl := &stalledSFTPCloser{
		fn: func() {
			_ = sw.Close()
			_ = ow.Close()
			_ = sr.Close()
			_ = or.Close()
			_ = sc.Close()
			<-done
		},
	}
	return sc, cl
}

func TestCPDirectionCancelsStalledTransferAndDropsDiscoveryDeadline(t *testing.T) {
	newTestHost(t)
	id := newSession(t, "work", "sleep", "60")
	localFile := filepath.Join(t.TempDir(), "in.txt")
	if err := os.WriteFile(localFile, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	localDst := t.TempDir()

	for _, dir := range []string{"from_session", "to_session"} {
		t.Run(dir, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cmd := cpCmd()
			ios := &IOStreams{In: strings.NewReader(""), Out: io.Discard, ErrOut: io.Discard}
			attachIO(cmd, ios)
			cmd.SetContext(withApp(withIO(ctx, ios), defaultApp()))

			var openCtx context.Context
			var closer *stalledSFTPCloser
			openSFTP := func(octx context.Context, _ client.Host, _ *client.Session) (*sftp.Client, io.Closer, error) {
				openCtx = octx
				var sc *sftp.Client
				sc, closer = newStalledSFTPClient(t)
				go func() {
					time.Sleep(30 * time.Millisecond)
					cancel()
				}()
				return sc, closer, nil
			}
			start := time.Now()
			err := runCPDirectionWith(
				cmd,
				client.Settings{},
				"box/"+id,
				dir,
				localFile,
				localDst,
				"stalled.txt",
				client.CopyOptions{MaxBytes: 1 << 20},
				false,
				openSFTP,
			)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("runCPDirectionWith(%s) err = %v, want context.Canceled", dir, err)
			}
			if _, ok := openCtx.Deadline(); !ok {
				t.Fatalf("runCPDirectionWith(%s) passed unbounded context to openSFTP", dir)
			}
			if !errors.Is(openCtx.Err(), context.Canceled) {
				t.Fatalf("runCPDirectionWith(%s) did not cancel openCtx immediately after openSFTP returned: %v", dir, openCtx.Err())
			}
			if closer == nil || closer.calls.Load() != 1 {
				t.Fatalf("closer.Close() calls = %v, want exactly 1", closer)
			}
			if time.Since(start) > 2*time.Second {
				t.Fatalf("runCPDirectionWith(%s) took too long to cancel: %v", dir, time.Since(start))
			}
		})
	}

	t.Run("handshake_timeout_bounds_openSFTP", func(t *testing.T) {
		origOpen := cpOpenTimeout
		cpOpenTimeout = 10 * time.Millisecond
		t.Cleanup(func() { cpOpenTimeout = origOpen })

		cmd := cpCmd()
		ios := &IOStreams{In: strings.NewReader(""), Out: io.Discard, ErrOut: io.Discard}
		attachIO(cmd, ios)
		cmd.SetContext(withApp(withIO(context.Background(), ios), defaultApp()))

		openSFTP := func(octx context.Context, _ client.Host, _ *client.Session) (*sftp.Client, io.Closer, error) {
			<-octx.Done()
			return nil, nil, octx.Err()
		}
		err := runCPDirectionWith(cmd, client.Settings{}, "box/"+id, "from_session", localFile, localDst, "stalled.txt", client.CopyOptions{MaxBytes: 1 << 20}, false, openSFTP)
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Code != "cp_timeout" || ue.Kind != client.KindTimeout {
			t.Fatalf("handshake timeout err = %v, want cp_timeout/KindTimeout", err)
		}
	})

	t.Run("transfer_timeout_closes_stalled_sftp", func(t *testing.T) {
		origTransfer := cpTransferTimeout
		cpTransferTimeout = 20 * time.Millisecond
		t.Cleanup(func() { cpTransferTimeout = origTransfer })

		cmd := cpCmd()
		ios := &IOStreams{In: strings.NewReader(""), Out: io.Discard, ErrOut: io.Discard}
		attachIO(cmd, ios)
		cmd.SetContext(withApp(withIO(context.Background(), ios), defaultApp()))

		var closer *stalledSFTPCloser
		openSFTP := func(_ context.Context, _ client.Host, _ *client.Session) (*sftp.Client, io.Closer, error) {
			var sc *sftp.Client
			sc, closer = newStalledSFTPClient(t)
			return sc, closer, nil
		}
		err := runCPDirectionWith(cmd, client.Settings{}, "box/"+id, "from_session", localFile, localDst, "stalled.txt", client.CopyOptions{MaxBytes: 1 << 20}, false, openSFTP)
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Code != "cp_timeout" || ue.Kind != client.KindTimeout {
			t.Fatalf("transfer timeout err = %v, want cp_timeout/KindTimeout", err)
		}
		if closer == nil || closer.calls.Load() != 1 {
			t.Fatalf("closer.Close() calls = %v, want 1", closer)
		}
	})
}
