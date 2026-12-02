//go:build unix

package host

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
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
)

const (
	bridgeBlockingStdioEnv  = "HOST_TEST_BRIDGE_BLOCKING_STDIO"
	bridgeBlockingStdioMode = "HOST_TEST_BRIDGE_BLOCKING_MODE"
)

func TestCancelFuncsRejectNonPollableOSFile(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "regular-*")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if got := cancelReaderFunc(f); got != nil {
		t.Fatal("cancelReaderFunc(regular file) != nil, want nil")
	}
	if got := cancelWriterFunc(f); got != nil {
		t.Fatal("cancelWriterFunc(regular file) != nil, want nil")
	}

	// Raw blocking pipe fd wrapped in os.NewFile without O_NONBLOCK is not pollable.
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		t.Fatalf("unix.Pipe: %v", err)
	}
	rRaw := os.NewFile(uintptr(fds[0]), "raw-r")
	wRaw := os.NewFile(uintptr(fds[1]), "raw-w")
	defer rRaw.Close()
	defer wRaw.Close()
	if got := cancelReaderFunc(rRaw); got != nil {
		t.Fatal("cancelReaderFunc(unpromoted blocking pipe) != nil, want nil")
	}
	if got := cancelWriterFunc(wRaw); got != nil {
		t.Fatal("cancelWriterFunc(unpromoted blocking pipe) != nil, want nil")
	}
}

func TestRunBridgeInheritedBlockingStdioHelper(t *testing.T) {
	if os.Getenv(bridgeBlockingStdioEnv) != "1" {
		return
	}
	mode := os.Getenv(bridgeBlockingStdioMode)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	m := &Manifest{
		Schema: 1,
		ID:     "stdf2345",
		Name:   "stdf",
		Cwd:    home,
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := m.Save(); err != nil {
		t.Fatalf("save manifest: %v", err)
	}

	failed := false
	failf := func(format string, args ...any) {
		failed = true
		_, _ = fmt.Fprintf(os.Stderr, format+"\n", args...)
	}

	oldHook := WalledStoppedSFTP
	t.Cleanup(func() { WalledStoppedSFTP = oldHook })
	WalledStoppedSFTP = func(_ *Manifest, reqID uint64, r *bufio.Reader, out io.Writer, writeResp func(proto.Response) error, cancelRead, cancelWrite func()) bool {
		if cancelRead == nil || cancelWrite == nil {
			failf("expected promoted stdio to provide non-nil cancelRead and cancelWrite")
			return true
		}
		if err := writeResp(proto.Response{ID: reqID, OK: true}); err != nil {
			failf("writeResp: %v", err)
			return true
		}
		switch mode {
		case "open-stdin", "socketpair-open-stdin":
			readDone := make(chan error, 1)
			go func() {
				var buf [16]byte
				_, err := r.Read(buf[:])
				readDone <- err
			}()
			time.Sleep(40 * time.Millisecond)
			cancelRead()
			select {
			case <-readDone:
			case <-time.After(1 * time.Second):
				failf("blocked read on inherited %s did not unblock after cancelRead", mode)
			}
		case "stalled-stdout":
			writeDone := make(chan error, 1)
			go func() {
				chunk := make([]byte, 64<<10)
				for {
					if _, err := out.Write(chunk); err != nil {
						writeDone <- err
						return
					}
				}
			}()
			// Wait until the OS pipe buffer fills and out.Write blocks.
			time.Sleep(80 * time.Millisecond)
			cancelWrite()
			select {
			case <-writeDone:
			case <-time.After(1 * time.Second):
				failf("blocked write on inherited pipe did not unblock after cancelWrite")
			}
		default:
			failf("unknown mode %q", mode)
		}
		return true
	}

	_ = RunBridge(BridgeInput(os.Stdin, nil), os.Stdout)
	if failed {
		os.Exit(1)
	}
	os.Exit(0)
}

func TestRunBridgeInheritedBlockingStdioStoppedSFTP(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	runMode := func(t *testing.T, mode string, useSocketpair bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestRunBridgeInheritedBlockingStdioHelper$")
		cmd.Env = append(os.Environ(), bridgeBlockingStdioEnv+"=1", bridgeBlockingStdioMode+"="+mode)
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
		argsRaw, _ := json.Marshal(api.SessionStreamArgs{ID: "stdf2345", AllowStopped: true})
		if err := cw.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: api.OpSFTP, Args: argsRaw}); err != nil {
			t.Fatalf("write sftp req: %v", err)
		}
		rf, err := proto.Read(cr)
		if err != nil || rf.Type != proto.TResponse {
			t.Fatalf("read sftp resp: %v (type=%v)", err, rf.Type)
		}
		// Keep parentIn open and stop draining parentOut: the subprocess must
		// unblock via promoted non-blocking stdio and exit promptly.
		if err := cmd.Wait(); err != nil {
			if ctx.Err() != nil {
				t.Fatalf("subprocess %s hung past 5s on inherited blocking stdio (stderr=%s)", mode, errBuf.String())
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
