//go:build unix

package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
)

const (
	stoppedSFTPBlockingEnv  = "SUPERVISOR_TEST_STOPPED_SFTP_BLOCKING"
	stoppedSFTPBlockingMode = "SUPERVISOR_TEST_STOPPED_SFTP_MODE"
)

func TestStoppedSFTPInheritedBlockingStdioHelper(t *testing.T) {
	if os.Getenv(stoppedSFTPBlockingEnv) != "1" {
		return
	}
	mode := os.Getenv(stoppedSFTPBlockingMode)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	m := &host.Manifest{
		Schema: 1,
		ID:     "sbcl2345",
		Name:   "sbcl",
		Cwd:    home,
		Wall:   &host.WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := m.Save(); err != nil {
		t.Fatalf("save manifest: %v", err)
	}

	failed := false
	failf := func(format string, args ...any) {
		failed = true
		_, _ = fmt.Fprintf(os.Stderr, format+"\n", args...)
	}

	teardownRan := false
	oldHook := host.WalledStoppedSFTP
	t.Cleanup(func() { host.WalledStoppedSFTP = oldHook })
	host.WalledStoppedSFTP = func(_ *host.Manifest, reqID uint64, r *bufio.Reader, out io.Writer, writeResp func(proto.Response) error, cancelRead, cancelWrite func()) bool {
		if cancelRead == nil || cancelWrite == nil {
			failf("expected promoted bridge stdio to supply cancelRead and cancelWrite")
			return true
		}
		if err := writeResp(proto.Response{ID: reqID, OK: true}); err != nil {
			failf("writeResp: %v", err)
			return true
		}
		defer func() { teardownRan = true }()

		cliConn := newStdioNetConnWithCancel(r, out, cancelRead, cancelWrite)
		cliLink := link.New(cliConn, link.Supervisor, link.Options{
			Opener:               link.BridgeOpener(),
			AllowVersionMismatch: true,
			MaxSupervisorStreams: 4,
			MaxGuestStreams:      1,
		})
		if mode == "stalled-stdout" {
			// Fill the inherited pipe's kernel buffer so cliLink's writeLoop
			// blocks inside os.Stdout.Write before Close runs.
			chunk := make([]byte, 64<<10)
			for range 8 {
				_ = cliConn.SetWriteDeadline(time.Now().Add(40 * time.Millisecond))
				if _, err := cliConn.Write(chunk); err != nil {
					break
				}
			}
			_ = cliConn.SetWriteDeadline(time.Time{})
		}
		openCtx, openCancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		_, _ = cliLink.Open(openCtx, link.KindSFTP, nil)
		openCancel()

		closeDone := make(chan error, 1)
		go func() { closeDone <- cliLink.Close() }()
		select {
		case <-closeDone:
		case <-time.After(1 * time.Second):
			failf("cliLink.Close hung on inherited blocking stdio (%s)", mode)
			return true
		}
		select {
		case <-cliConn.readDone:
		default:
			failf("read pump not joined on %s", mode)
		}
		select {
		case <-cliConn.writeDone:
		default:
			failf("write pump not joined on %s", mode)
		}
		return true
	}

	_ = host.RunBridge(host.BridgeInput(os.Stdin, nil), os.Stdout)
	if !teardownRan {
		failf("stopped-SFTP defer teardown never ran for %s", mode)
	}
	if failed {
		os.Exit(1)
	}
	os.Exit(0)
}

func TestStoppedSFTPInheritedBlockingStdioReleasesSandboxAndLock(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	runMode := func(t *testing.T, mode string, useSocketpair bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestStoppedSFTPInheritedBlockingStdioHelper$")
		cmd.Env = append(os.Environ(), stoppedSFTPBlockingEnv+"=1", stoppedSFTPBlockingMode+"="+mode)
		var errBuf strings.Builder
		cmd.Stderr = &errBuf

		var parentIn io.Writer
		var parentOut io.Reader
		if useSocketpair {
			fds, serr := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
			if serr != nil {
				t.Fatalf("Socketpair: %v", serr)
			}
			parentEnd := os.NewFile(uintptr(fds[0]), "parent-sock")
			childEnd := os.NewFile(uintptr(fds[1]), "child-sock")
			defer parentEnd.Close()
			defer childEnd.Close()
			cmd.Stdin = childEnd
			cmd.Stdout = childEnd
			parentIn = parentEnd
			parentOut = parentEnd
		} else {
			inR, inW, perr := os.Pipe()
			if perr != nil {
				t.Fatal(perr)
			}
			defer inR.Close()
			defer inW.Close()
			if err := unix.SetNonblock(int(inR.Fd()), false); err != nil {
				t.Fatalf("SetNonblock(inR, false): %v", err)
			}
			outR, outW, perr := os.Pipe()
			if perr != nil {
				t.Fatal(perr)
			}
			defer outR.Close()
			defer outW.Close()
			if err := unix.SetNonblock(int(outW.Fd()), false); err != nil {
				t.Fatalf("SetNonblock(outW, false): %v", err)
			}
			cmd.Stdin = inR
			cmd.Stdout = outW
			parentIn = inW
			parentOut = outR
		}

		if err := cmd.Start(); err != nil {
			t.Fatalf("start subprocess: %v", err)
		}
		cw := proto.NewWriter(parentIn)
		cr := bufio.NewReader(parentOut)
		if err := cw.WriteJSON(proto.THello, proto.Hello{
			Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "client",
		}); err != nil {
			t.Fatalf("write hello: %v", err)
		}
		hf, err := proto.Read(cr)
		if err != nil || hf.Type != proto.THello {
			t.Fatalf("read hello: %v (type=%v)", err, hf.Type)
		}
		argsRaw, _ := json.Marshal(api.SessionStreamArgs{ID: "sbcl2345", AllowStopped: true})
		if err := cw.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: api.OpSFTP, Args: argsRaw}); err != nil {
			t.Fatalf("write sftp req: %v", err)
		}
		rf, err := proto.Read(cr)
		if err != nil || rf.Type != proto.TResponse {
			t.Fatalf("read sftp resp: %v (type=%v)", err, rf.Type)
		}
		if err := cmd.Wait(); err != nil {
			if ctx.Err() != nil {
				t.Fatalf("subprocess %s hung past 5s (stderr=%s)", mode, errBuf.String())
			}
			t.Fatalf("subprocess %s failed: %v (stderr=%s)", mode, err, errBuf.String())
		}
	}

	t.Run("pipe_open_stdin", func(t *testing.T) {
		runMode(t, "open-stdin", false)
	})
	t.Run("pipe_stalled_stdout", func(t *testing.T) {
		runMode(t, "stalled-stdout", false)
	})
	t.Run("socketpair_open_stdin", func(t *testing.T) {
		runMode(t, "socketpair-open-stdin", true)
	})
}
