//go:build unix

package host

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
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

func makeRawBlockingPipe(t *testing.T, name string) (r, w *os.File) {
	t.Helper()
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		t.Fatalf("unix.Pipe(%s): %v", name, err)
	}
	r = os.NewFile(uintptr(fds[0]), name+"-r")
	w = os.NewFile(uintptr(fds[1]), name+"-w")
	t.Cleanup(func() {
		_ = r.Close()
		_ = w.Close()
	})
	return r, w
}

func TestDecodeBoundedJSONPromotesBlockingUnixPipe(t *testing.T) {
	// 1. Unpromoted blocking Unix pipe times out promptly without closing fd.
	rRaw, _ := makeRawBlockingPipe(t, "json-timeout")
	if err := rRaw.SetReadDeadline(time.Time{}); !errors.Is(err, os.ErrNoDeadline) {
		t.Fatalf("precondition: SetReadDeadline on raw blocking pipe = %v, want os.ErrNoDeadline", err)
	}
	errCh := make(chan error, 1)
	go func() {
		var dst map[string]any
		errCh <- decodeBoundedJSON(rRaw, 1024, 50*time.Millisecond, &dst)
	}()
	select {
	case err := <-errCh:
		if !errors.Is(err, errRequestTimeout) {
			t.Fatalf("decodeBoundedJSON(blocking pipe timeout) = %v, want errRequestTimeout", err)
		}
	case <-time.After(time.Second):
		t.Fatal("decodeBoundedJSON deadlocked on unpromoted blocking Unix pipe")
	}
	if _, serr := rRaw.Stat(); serr != nil {
		t.Fatalf("decodeBoundedJSON closed original blocking pipe fd: %v", serr)
	}

	// 2. Unpromoted blocking Unix pipe delivers valid JSON and keeps original fd open.
	rData, wData := makeRawBlockingPipe(t, "json-data")
	if _, err := wData.Write([]byte(`{"ok":true}`)); err != nil {
		t.Fatal(err)
	}
	if err := wData.Close(); err != nil {
		t.Fatal(err)
	}
	var got map[string]bool
	if err := decodeBoundedJSON(rData, 1024, time.Second, &got); err != nil {
		t.Fatalf("decodeBoundedJSON(blocking pipe data) = %v, want nil", err)
	}
	if !got["ok"] {
		t.Fatalf("decoded = %+v, want ok=true", got)
	}
	if _, serr := rData.Stat(); serr != nil {
		t.Fatalf("decodeBoundedJSON closed original data pipe fd: %v", serr)
	}

	// 3. Regular *os.File reads synchronously without closing fd.
	reg, err := os.CreateTemp(t.TempDir(), "json-reg-*")
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()
	if _, err := reg.WriteString(`{"reg":true}`); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	got = nil
	if err := decodeBoundedJSON(reg, 1024, time.Second, &got); err != nil {
		t.Fatalf("decodeBoundedJSON(regular file) = %v, want nil", err)
	}
	if !got["reg"] {
		t.Fatalf("decoded regular file = %+v, want reg=true", got)
	}
	if _, serr := reg.Stat(); serr != nil {
		t.Fatalf("decodeBoundedJSON closed regular file: %v", serr)
	}
}

func TestRunSSHExecPromotesBlockingUnixPipe(t *testing.T) {
	// Direct interruptExecInput must refuse non-pollable *os.File values so
	// ServeSSHExecCmd callers cannot deadlock in Close(); <-inDone.
	rawR, _ := makeRawBlockingPipe(t, "interrupt-check")
	if interruptExecInput(rawR) {
		t.Fatal("interruptExecInput(unpromoted blocking pipe) = true, want false")
	}
	if _, serr := rawR.Stat(); serr != nil {
		t.Fatalf("interruptExecInput closed unpromoted blocking pipe: %v", serr)
	}
	reg, err := os.CreateTemp(t.TempDir(), "interrupt-reg-*")
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()
	if interruptExecInput(reg) {
		t.Fatal("interruptExecInput(regular file) = true, want false")
	}
	if _, serr := reg.Stat(); serr != nil {
		t.Fatalf("interruptExecInput closed regular file: %v", serr)
	}

	// RunSSHExec over unpromoted blocking Unix pipes must exit promptly after
	// TEnded while the client keeps stdin open (both pipe and PTY modes).
	work := t.TempDir()
	const id = "pipe2345"
	saveTestManifest(t, id, work)

	for _, usePTY := range []bool{false, true} {
		mode := "pipe"
		if usePTY {
			mode = "pty"
		}
		t.Run(mode, func(t *testing.T) {
			inR, inW := makeRawBlockingPipe(t, "exec-in-"+mode)
			outR, outW := makeRawBlockingPipe(t, "exec-out-"+mode)
			if err := inR.SetReadDeadline(time.Time{}); !errors.Is(err, os.ErrNoDeadline) {
				t.Fatalf("precondition: SetReadDeadline on raw blocking inR = %v, want os.ErrNoDeadline", err)
			}

			errCh := make(chan error, 1)
			go func() {
				errCh <- RunSSHExec(id, inR, outW)
			}()

			cw := proto.NewWriter(inW)
			cr := bufio.NewReader(outR)
			argsBytes, _ := json.Marshal(api.SSHExecArgs{
				Command: "printf done",
				PTY:     usePTY,
				Cols:    80,
				Rows:    24,
			})
			if err := cw.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: "exec", Args: argsBytes}); err != nil {
				t.Fatal(err)
			}
			rf, err := proto.Read(cr)
			if err != nil || rf.Type != proto.TResponse {
				t.Fatalf("start response = %v, %v", rf.Type, err)
			}
			var sawOut strings.Builder
			for {
				fr, rerr := proto.Read(cr)
				if rerr != nil {
					t.Fatalf("read frame: %v", rerr)
				}
				if fr.Type == proto.TOutput && len(fr.Payload) > 1 {
					sawOut.Write(fr.Payload[1:])
				}
				if fr.Type == proto.TEnded {
					break
				}
			}
			if !strings.Contains(sawOut.String(), "done") {
				t.Fatalf("output = %q, want substring %q", sawOut.String(), "done")
			}
			// Deliberately keep inW open; RunSSHExec must exit promptly via promoted stdio.
			select {
			case err := <-errCh:
				if err != nil {
					t.Fatalf("RunSSHExec(%s) on blocking Unix pipe: %v", mode, err)
				}
			case <-time.After(3 * time.Second):
				t.Fatalf("RunSSHExec(%s) deadlocked after TEnded on unpromoted blocking Unix pipe", mode)
			}
			if _, serr := inR.Stat(); serr != nil {
				t.Fatalf("RunSSHExec(%s) closed original inR fd: %v", mode, serr)
			}
		})
	}
}
