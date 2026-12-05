package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/jail"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/supervisor"
	"github.com/iamlakshya/simstim/internal/version"
)

// The tests in this binary may start it again as a session's holder.
func TestMain(m *testing.M) { hosttest.Main(m) }

// A program in session A runs the helper's own rm, and restore, on session
// B. The helper refuses before it stops anything, and B keeps running.
func TestRmFromInsideASessionIsRefused(t *testing.T) {
	hosttest.New(t)
	b, err := host.New(host.NewArgs{Name: "b", Cwd: "~", Argv: []string{"sleep", "60"}})
	if err != nil {
		t.Fatal(err)
	}
	hosttest.InSession(t, "aaaa2222")
	var pe *proto.Error
	if err := runRm([]string{b.ID}); !errors.As(err, &pe) || pe.Code != "forbidden" || pe.Hint == "" {
		t.Fatalf("rm from inside a session = %v, want forbidden with a hint", err)
	}
	if err := runRestore([]string{"--all"}); !errors.As(err, &pe) || pe.Code != "forbidden" {
		t.Fatalf("restore from inside a session = %v, want forbidden", err)
	}
	list, err := host.List()
	if err != nil || len(list) != 1 || list[0].ID != b.ID || !list[0].Alive {
		t.Fatalf("after rm from inside a session: %+v, %v", list, err)
	}
}

// The helper's own `new` reads a memory cap as the client does, and refuses a
// bad one with a hint.
func TestNewArgsMemoryMax(t *testing.T) {
	for size, want := range map[string]int64{"4G": 4 << 30, "4Gi": 4 << 30, "512MiB": 512 << 20, "auto": 0} {
		a, err := newArgs([]string{"--name", "x", "--memory-max", size, "--", "sleep", "60"})
		if err != nil || a.MemoryMax != want || a.Name != "x" || len(a.Argv) != 2 {
			t.Errorf("new --memory-max %s = %+v, %v, want a cap of %d", size, a, err, want)
		}
	}
	for _, size := range []string{"100M", "4096", "infinity", "4 gigs"} {
		_, err := newArgs([]string{"--memory-max", size})
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "memory_max" || !strings.Contains(pe.Hint, api.MemorySizes) {
			t.Errorf("new --memory-max %q = %v, want a memory_max error with a hint", size, err)
		}
	}
}

func TestRunWallInstallRejectsBadArgs(t *testing.T) {
	for _, args := range [][]string{
		{"install"},
		{"install", "bogus"},
		{"install", "microvm", "extra"},
	} {
		err := runWall(args)
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Hint == "" || !strings.Contains(pe.Hint, "microvm") {
			t.Errorf("runWall(%v) = %v, want *proto.Error with Hint naming microvm", args, err)
		}
		var stderr bytes.Buffer
		writeCLIError(&stderr, err)
		if !strings.Contains(stderr.String(), "\n\nTry: ") {
			t.Errorf("formatted wall error missing blank-line Try hint: %q", stderr.String())
		}
	}
}

func TestNewArgsRejectsMissingValuesUnknownFlagsAndStrayArgs(t *testing.T) {
	bad := [][]string{
		{"--agent", "shell", "--wall"},
		{"--agent", "shell", "--memory-max"},
		{"--agent", "shell", "--dir"},
		{"--agent", "shell", "--wal", "microvm"},
		{"--agent", "shell", "--bogus"},
		{"--agent", "shell", "stray-positional"},
		{"--setup", "--no-setup"},
	}
	for _, args := range bad {
		_, err := newArgs(args)
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Hint == "" {
			t.Errorf("newArgs(%v) = %v, want *proto.Error with hint", args, err)
		}
	}
	a, err := newArgs([]string{"--agent", "shell", "--wall", "microvm", "--dir", "/tmp", "--mkdir", "--", "sh", "-c", "true"})
	if err != nil {
		t.Fatalf("valid newArgs: %v", err)
	}
	if a.Agent != "shell" || a.Wall != "microvm" || a.Cwd != "/tmp" || !a.MakeFolder || len(a.Argv) != 3 {
		t.Fatalf("valid newArgs = %+v", a)
	}
}

func TestImageArgParsersRejectInvalidInput(t *testing.T) {
	for _, args := range [][]string{
		{"ghcr.io/acme/dev", "--digest"},
		{"ghcr.io/acme/dev", "--arch"},
		{"ghcr.io/acme/dev", "--expected-root-hash"},
		{"ghcr.io/acme/dev", "--unknown"},
		{"ghcr.io/acme/dev", "extra-ref"},
		{"--json"},
	} {
		if _, _, err := parseImagePullArgs(args); err == nil {
			t.Errorf("parseImagePullArgs(%v) = nil, want error", args)
		}
	}
	for _, args := range [][]string{
		{"--force"},
		{"sha256:abc", "extra"},
		{"--json"},
	} {
		if _, _, err := parseImageRmArgs(args); err == nil {
			t.Errorf("parseImageRmArgs(%v) = nil, want error", args)
		}
	}
	for _, args := range [][]string{
		{"--agent"},
		{"--agent", ""},
		{"--bogus"},
		{"stray"},
	} {
		if _, _, _, err := parseImageAgentsArgs(args); err == nil {
			t.Errorf("parseImageAgentsArgs(%v) = nil, want error", args)
		}
	}
}

func TestRunCLIErrorHintFormatting(t *testing.T) {
	var stderr bytes.Buffer
	if code := runCLI([]string{"bogus-subcmd"}, &stderr); code != 1 {
		t.Fatalf("unknown command code = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "Error: unknown command") || !strings.Contains(stderr.String(), "\n\nTry: ") {
		t.Fatalf("unknown command stderr = %q, want Error and blank-line Try hint", stderr.String())
	}

	stderr.Reset()
	writeCLIError(&stderr, errors.New("plain failure"))
	if !strings.Contains(stderr.String(), "Error: plain failure\n\nTry: ") {
		t.Fatalf("plain error stderr = %q, want fallback Try hint", stderr.String())
	}

	stderr.Reset()
	writeCLIErrorFor(&stderr, jail.ExecSubcommand, errors.New("jail-exec: exec /proc/self/fd/3: permission denied"))
	if got := stderr.String(); got != "Error: jail-exec: exec /proc/self/fd/3: permission denied\n" {
		t.Fatalf("jail-exec stderr = %q, must not append --help fallback hint", got)
	}
}

func TestStrictFlagParsingForHostSubcommands(t *testing.T) {
	hosttest.New(t)

	// Place aged helper directories so any unintended prune execution would
	// remove the oldest entries.
	oldTime := time.Now().Add(-48 * time.Hour)
	agedDirs := make([]string, 0, 4)
	for _, ver := range []string{"0.0.1", "0.0.2", "0.0.3", "0.0.4"} {
		dir := filepath.Join(paths.BinDir(), ver)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(dir, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
		agedDirs = append(agedDirs, dir)
	}

	cases := []struct {
		name string
		run  func([]string) error
		bad  [][]string
	}{
		{
			name: "ls",
			run:  runLs,
			bad:  [][]string{{"--help"}, {"--bogus"}, {"--json", "extra"}, {"extra"}},
		},
		{
			name: "doctor",
			run:  runDoctor,
			bad:  [][]string{{"--help"}, {"--bogus"}, {"--json", "extra"}, {"extra"}},
		},
		{
			name: "wall probe",
			run:  runWall,
			bad:  [][]string{{"probe", "--help"}, {"probe", "--bogus"}, {"probe", "--json", "extra"}, {"probe", "extra"}},
		},
		{
			name: "restore",
			run:  runRestore,
			bad:  [][]string{{"--help"}, {"--dry-run"}, {"--bogus"}, {"--all", "extra"}, {"extra"}},
		},
		{
			name: "prune",
			run:  runPrune,
			bad:  [][]string{{"--help"}, {"--dry-run"}, {"--json"}, {"--bogus"}, {"extra"}},
		},
		{
			name: "image ls",
			run:  runImageLs,
			bad:  [][]string{{"--help"}, {"--bogus"}, {"--json", "extra"}, {"extra"}},
		},
	}

	for _, tc := range cases {
		for _, args := range tc.bad {
			err := tc.run(args)
			var pe *proto.Error
			if !errors.As(err, &pe) || pe.Code != "usage" || pe.Hint == "" {
				t.Errorf("%s(%v) = %v, want usage *proto.Error with hint", tc.name, args, err)
			}
		}
	}

	if err := runImageLs([]string{"--bogus"}); err == nil || !strings.Contains(err.Error(), `image ls: unknown flag "--bogus"`) {
		t.Errorf("runImageLs(--bogus) = %v, want image ls: unknown flag", err)
	}

	// Confirm rejected prune flags did not delete any aged helper directory.
	for _, dir := range agedDirs {
		if _, err := os.Stat(dir); err != nil {
			t.Fatalf("rejected prune deleted %s: %v", dir, err)
		}
	}
}

type wedgedHelperSandbox struct {
	done         chan struct{}
	retryKillCh  chan struct{}
	killCalls    atomic.Int32
	destroyCalls atomic.Int32
}

func (*wedgedHelperSandbox) Start(context.Context) (net.Conn, error) {
	supConn, guestConn := net.Pipe()
	go func() { _ = guestConn.Close() }()
	return supConn, nil
}

func (*wedgedHelperSandbox) Stop(context.Context, time.Duration) error {
	return errors.New("stop failed")
}

func (w *wedgedHelperSandbox) Kill() error {
	if n := w.killCalls.Add(1); n >= 2 {
		select {
		case w.retryKillCh <- struct{}{}:
		default:
		}
	}
	return errors.New("still wedged")
}

func (w *wedgedHelperSandbox) Wait() supervisor.Exit {
	<-w.done
	return supervisor.Exit{}
}

func (w *wedgedHelperSandbox) Destroy() error {
	w.destroyCalls.Add(1)
	return nil
}

func TestHostHelperJoinsPendingStoppedSandboxCleanupsBeforeExit(t *testing.T) {
	runCase := func(t *testing.T, name, id string, argv []string, writeStdin func(*os.File)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			hosttest.New(t)
			t.Cleanup(supervisor.SetStoppedCleanupTimeoutsForTest(30*time.Millisecond, 40*time.Millisecond, 10*time.Millisecond))

			now := time.Now().UTC()
			work := t.TempDir()
			m := &host.Manifest{
				Schema:    1,
				ID:        id,
				Name:      name,
				CreatedAt: now,
				Agent:     host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
				Cwd:       work,
				Status:    host.Status{State: host.StateStopped, Since: now},
				Wall:      &host.WallRecord{Level: "process", Driver: "plain", WorkspaceHost: work, WorkspaceGuest: work},
			}
			if err := m.Save(); err != nil {
				t.Fatal(err)
			}

			sb := &wedgedHelperSandbox{
				done:        make(chan struct{}),
				retryKillCh: make(chan struct{}, 1),
			}
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(sb.done) }) }

			var createdTmp string
			var tmpMu sync.Mutex
			prevFactory := supervisor.BundleSandboxFactory
			supervisor.BundleSandboxFactory = func(_ *host.Manifest, tmpDir string) (supervisor.Sandbox, error) {
				tmpMu.Lock()
				createdTmp = tmpDir
				tmpMu.Unlock()
				return sb, nil
			}
			t.Cleanup(func() {
				supervisor.BundleSandboxFactory = prevFactory
				release()
				supervisor.WaitPendingCleanups()
			})

			inR, inW, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			outR, outW, err := os.Pipe()
			if err != nil {
				_ = inR.Close()
				_ = inW.Close()
				t.Fatal(err)
			}
			writeStdin(inW)
			_ = inW.Close()

			drainDone := make(chan struct{})
			go func() {
				defer close(drainDone)
				_, _ = io.Copy(io.Discard, outR)
			}()

			origIn, origOut := os.Stdin, os.Stdout
			os.Stdin, os.Stdout = inR, outW
			var stderr bytes.Buffer
			var exitCode atomic.Int32
			cliDone := make(chan struct{})
			go func() {
				defer close(cliDone)
				exitCode.Store(int32(runCLI(argv, &stderr)))
			}()
			t.Cleanup(func() {
				release()
				<-cliDone
				os.Stdin, os.Stdout = origIn, origOut
				_ = inR.Close()
				_ = outW.Close()
				<-drainDone
				_ = outR.Close()
			})

			// Deferred cleanup must keep retrying Kill() while the helper command
			// stays alive waiting for WaitPendingCleanups() before returning.
			select {
			case <-sb.retryKillCh:
			case <-cliDone:
				t.Fatalf("runCLI(%v) exited early with code %d before deferred cleanup joined (stderr=%q)", argv, exitCode.Load(), stderr.String())
			case <-time.After(3 * time.Second):
				t.Fatalf("timed out waiting for deferred cleanup retry Kill() in %s", name)
			}

			select {
			case <-cliDone:
				t.Fatalf("runCLI(%v) returned (code=%d) while sandbox Wait() was still blocked", argv, exitCode.Load())
			default:
			}
			if got := sb.destroyCalls.Load(); got != 0 {
				t.Fatalf("destroyCalls before Wait() returned = %d, want 0", got)
			}
			if unlock, lerr := host.LockSessionWait(id, 30*time.Millisecond); lerr == nil {
				unlock()
				t.Fatalf("%s released session lock before deferred cleanup confirmed exit", name)
			}

			// Releasing sandbox Wait() lets deferred cleanup run Destroy, remove tmpDir,
			// release the flock, and unblock runCLI to return cleanly.
			release()
			select {
			case <-cliDone:
			case <-time.After(3 * time.Second):
				t.Fatalf("runCLI(%v) did not return after deferred cleanup finished", argv)
			}
			if got := sb.destroyCalls.Load(); got != 1 {
				t.Fatalf("destroyCalls after exit = %d, want 1", got)
			}
			tmpMu.Lock()
			tmpDir := createdTmp
			tmpMu.Unlock()
			if tmpDir == "" {
				t.Fatal("BundleSandboxFactory was not called")
			}
			if _, statErr := os.Stat(tmpDir); !os.IsNotExist(statErr) {
				t.Fatalf("tmpDir %s still exists after helper exited: %v", tmpDir, statErr)
			}
			unlock, lerr := host.LockSessionWait(id, time.Second)
			if lerr != nil {
				t.Fatalf("session lock still held after helper exited: %v", lerr)
			}
			unlock()
		})
	}

	runCase(t, "pull-bundle", "hplb2345", []string{"pull-bundle", "hplb2345"}, func(w *os.File) {
		_, _ = io.WriteString(w, "{\"probe_only\":true}\n")
	})

	runCase(t, "bridge-stopped-sftp", "hsft2345", []string{"bridge"}, func(w *os.File) {
		pw := proto.NewWriter(w)
		_ = pw.WriteJSON(proto.THello, proto.Hello{
			Magic:    proto.Magic,
			Protocol: version.Protocol,
			Version:  version.Version,
			Role:     "client",
		})
		rawArgs, _ := json.Marshal(api.SessionStreamArgs{ID: "hsft2345", AllowStopped: true})
		_ = pw.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: api.OpSFTP, Args: rawArgs})
	})
}
