package host

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/filelock"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestBoundedFileTailerDrainsLargeBurstInOnePass(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "burst.log")

	// Write > 160 KiB (> 2x 64 KiB read buffer and > 5x maxChunkBytes) in one burst.
	var buf bytes.Buffer
	const totalLines = 1200
	for i := range totalLines {
		fmt.Fprintf(&buf, "line-%04d %s\n", i, strings.Repeat("a", 140))
	}
	if err := os.WriteFile(logPath, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	tail := &boundedFileTailer{
		path:          logPath,
		maxChunkBytes: 32 << 10,
		maxLineBytes:  4 << 10,
	}
	var got []string
	collect := func(line []byte, oversized bool, _ os.FileInfo) error {
		if oversized {
			t.Fatalf("unexpected oversized line")
		}
		got = append(got, string(bytes.TrimSpace(line)))
		return nil
	}
	// A single drain call respects maxChunkBytes and reports more=true.
	more, err := tail.drain(context.Background(), collect)
	if err != nil {
		t.Fatalf("first drain: %v", err)
	}
	if !more || tail.offset != 32<<10 {
		t.Fatalf("first drain = (more=%v, offset=%d), want (true, %d)", more, tail.offset, 32<<10)
	}
	// Cancelled context stops drain immediately.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, cerr := tail.drain(cctx, collect); !errors.Is(cerr, context.Canceled) {
		t.Fatalf("cancelled drain err = %v, want context.Canceled", cerr)
	}
	// drainAll finishes remaining bounded batches without waiting for another event.
	if err := tail.drainAll(context.Background(), collect); err != nil {
		t.Fatalf("drainAll: %v", err)
	}
	if len(got) != totalLines {
		t.Fatalf("drained %d lines across bounded batches, want %d", len(got), totalLines)
	}
	if got[0] != fmt.Sprintf("line-0000 %s", strings.Repeat("a", 140)) ||
		got[totalLines-1] != fmt.Sprintf("line-%04d %s", totalLines-1, strings.Repeat("a", 140)) {
		t.Fatalf("first=%q last=%q", got[0], got[totalLines-1])
	}
	if tail.offset != int64(buf.Len()) {
		t.Fatalf("offset = %d, want %d", tail.offset, buf.Len())
	}

	// Rotating the file between bounded batches must finish draining the
	// captured unread range of the old inode before switching to the new file.
	t.Run("rotation_between_batches_preserves_old_inode_remainder", func(t *testing.T) {
		rotPath := filepath.Join(dir, "rotate-mid-burst.log")
		var oldBuf bytes.Buffer
		const oldLines = 600
		for i := range oldLines {
			fmt.Fprintf(&oldBuf, "old-%04d %s\n", i, strings.Repeat("b", 140))
		}
		if err := os.WriteFile(rotPath, oldBuf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		rotTail := &boundedFileTailer{
			path:          rotPath,
			maxChunkBytes: 32 << 10,
			maxLineBytes:  4 << 10,
		}
		t.Cleanup(func() { _ = rotTail.Close() })
		var rotGot []string
		collectRot := func(line []byte, oversized bool, _ os.FileInfo) error {
			if oversized {
				t.Fatalf("unexpected oversized line")
			}
			rotGot = append(rotGot, string(bytes.TrimSpace(line)))
			return nil
		}
		more, err := rotTail.drain(context.Background(), collectRot)
		if err != nil || !more {
			t.Fatalf("first rotated drain = (more=%v, err=%v), want (true, nil)", more, err)
		}
		if rotTail.activeFile == nil {
			t.Fatal("expected retained activeFile after partial batch")
		}
		if len(rotGot) == 0 || len(rotGot) >= oldLines {
			t.Fatalf("first batch read %d lines, want partial subset of %d", len(rotGot), oldLines)
		}

		// Rotate to a new inode while unread batches remain on the old inode.
		if err := os.Rename(rotPath, rotPath+".1"); err != nil {
			t.Fatal(err)
		}
		var newBuf bytes.Buffer
		const newLines = 5
		for i := range newLines {
			fmt.Fprintf(&newBuf, "new-%04d\n", i)
		}
		if err := os.WriteFile(rotPath, newBuf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}

		if err := rotTail.drainAll(context.Background(), collectRot); err != nil {
			t.Fatalf("drainAll after rotation: %v", err)
		}
		if rotTail.activeFile != nil {
			t.Fatal("retained activeFile not closed after drainAll completed")
		}
		if wantTotal := oldLines + newLines; len(rotGot) != wantTotal {
			t.Fatalf("drained %d lines across rotation, want %d", len(rotGot), wantTotal)
		}
		for i := range oldLines {
			want := fmt.Sprintf("old-%04d %s", i, strings.Repeat("b", 140))
			if rotGot[i] != want {
				t.Fatalf("old line %d = %q, want %q", i, rotGot[i], want)
			}
		}
		for i := range newLines {
			want := fmt.Sprintf("new-%04d", i)
			if rotGot[oldLines+i] != want {
				t.Fatalf("new line %d = %q, want %q", i, rotGot[oldLines+i], want)
			}
		}

		// Early Close releases a retained descriptor cleanly after a partial batch.
		earlyTail := &boundedFileTailer{
			path:          rotPath + ".1",
			maxChunkBytes: 32 << 10,
			maxLineBytes:  4 << 10,
		}
		if more, err := earlyTail.drain(context.Background(), func([]byte, bool, os.FileInfo) error { return nil }); err != nil || !more || earlyTail.activeFile == nil {
			t.Fatalf("early partial drain = (more=%v, err=%v, active=%v)", more, err, earlyTail.activeFile != nil)
		}
		if err := earlyTail.Close(); err != nil {
			t.Fatalf("earlyTail.Close: %v", err)
		}
		if earlyTail.activeFile != nil {
			t.Fatal("earlyTail.activeFile still set after Close")
		}
	})

	// Non-absent open errors (such as a symlink rejected by diag.OpenPlain)
	// surface from both boundedFileTailer.drain and readSessionLogFile.
	badPath := filepath.Join(dir, "bad.log")
	if err := os.Symlink(logPath, badPath); err != nil {
		t.Fatal(err)
	}
	badTail := &boundedFileTailer{path: badPath}
	if _, err := badTail.drain(context.Background(), collect); err == nil {
		t.Fatal("boundedFileTailer.drain swallowed symlink open error")
	}
	seq := 0
	if _, _, _, _, err := readSessionLogFile(badPath, sessionLogSource{name: api.LogSourceHolder}, nil, time.Time{}, time.Time{}, &seq); err == nil {
		t.Fatal("readSessionLogFile swallowed symlink open error")
	}

	// openBoundedTailReader returns non-EOF read errors instead of treating
	// them as clean EOF, and advances offset across a newline-free tail window.
	noNL := filepath.Join(dir, "nonl.log")
	if err := os.WriteFile(noNL, bytes.Repeat([]byte("x"), 200), 0o600); err != nil {
		t.Fatal(err)
	}
	rf, err := os.Open(noNL)
	if err != nil {
		t.Fatal(err)
	}
	_, off, done, err := openBoundedTailReader(rf, 200, 64, 128, "nonl")
	_ = rf.Close()
	if err != nil || !done || off != 200 {
		t.Fatalf("openBoundedTailReader(no newline) = (off=%d, done=%v, err=%v), want (200, true, nil)", off, done, err)
	}
	wf, err := os.OpenFile(noNL, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer wf.Close()
	if _, _, _, err := openBoundedTailReader(wf, 200, 64, 128, "writeonly"); err == nil {
		t.Fatal("openBoundedTailReader swallowed read error on write-only fd")
	}
}

func TestReadWatchEventsCapsFileSizeAndRingBuffer(t *testing.T) {
	home := testhome.TempDir(t, "evcap")
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	logPath := paths.EventsLog()
	if err := paths.EnsurePrivateDir(filepath.Dir(logPath)); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	// Write > maxEventsFileBytes (4 MiB) of older events, then 5 newest events.
	pad := strings.Repeat("p", 512)
	oldLine, err := json.Marshal(api.WatchEvent{
		V: 1, Event: api.EventStateChanged, Session: "sess2345", Name: "old", Detail: pad,
	})
	if err != nil {
		t.Fatal(err)
	}
	oldLine = append(oldLine, '\n')
	for written := int64(0); written < maxEventsFileBytes+(512<<10); written += int64(len(oldLine)) {
		if _, err := f.Write(oldLine); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 5 {
		line, err := json.Marshal(api.WatchEvent{
			V: 1, Event: api.EventNeedsInput, Session: "sess2345", Name: "new", Detail: fmt.Sprintf("tail-%d", i),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(append(line, '\n')); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	evs, err := ReadWatchEvents("sess2345", 3)
	if err != nil {
		t.Fatalf("ReadWatchEvents: %v", err)
	}
	if len(evs) != 3 {
		t.Fatalf("got %d events, want 3", len(evs))
	}
	for i, want := range []string{"tail-2", "tail-3", "tail-4"} {
		if evs[i].Detail != want {
			t.Fatalf("evs[%d].Detail = %q, want %q", i, evs[i].Detail, want)
		}
	}
}

func TestRecordWatchEventContentionTimesOutAndSkipsUnlockedWrite(t *testing.T) {
	home := testhome.TempDir(t, "evbusy")
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	if err := paths.EnsurePrivateDir(filepath.Dir(paths.EventsLock())); err != nil {
		t.Fatal(err)
	}
	unlock, err := filelock.Lock(paths.EventsLock(), time.Second, true)
	if err != nil {
		t.Fatalf("lock EventsLock: %v", err)
	}
	defer unlock()

	start := time.Now()
	err = recordWatchEvent(api.WatchEvent{
		Event:   api.EventNeedsInput,
		Session: "busy2345",
		Name:    "blocked",
	}, 40*time.Millisecond)
	elapsed := time.Since(start)
	if !errors.Is(err, filelock.ErrBusy) {
		t.Fatalf("recordWatchEvent err = %v, want filelock.ErrBusy", err)
	}
	if elapsed > time.Second {
		t.Fatalf("recordWatchEvent waited %v under contention, want bounded wait", elapsed)
	}
	if _, serr := os.Stat(paths.EventsLog()); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("events.jsonl was written without holding lock (stat err=%v)", serr)
	}
}

func TestExecInputWriterSaturationReturnsStructuredErrorImmediately(t *testing.T) {
	blockWrite := make(chan struct{})
	inWrite := make(chan struct{}, 1)
	w := newExecInputWriter(func([]byte) error {
		select {
		case inWrite <- struct{}{}:
		default:
		}
		<-blockWrite
		return nil
	}, func() {
		select {
		case <-blockWrite:
		default:
			close(blockWrite)
		}
	})
	w.maxBytes = 64

	// First chunk starts writing and blocks inside writeFn.
	if err := w.enqueue(bytes.Repeat([]byte("a"), 32)); err != nil {
		t.Fatalf("enqueue 1: %v", err)
	}
	<-inWrite
	// Second chunk fills remaining budget.
	if err := w.enqueue(bytes.Repeat([]byte("b"), 32)); err != nil {
		t.Fatalf("enqueue 2: %v", err)
	}
	// Third chunk exceeds budget and must fail immediately without blocking.
	done := make(chan error, 1)
	go func() {
		done <- w.enqueue([]byte("c"))
	}()
	select {
	case err := <-done:
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "input_overflow" {
			t.Fatalf("enqueue overflow err = %#v, want proto.Error{Code:input_overflow}", err)
		}
	case <-time.After(time.Second):
		w.abort()
		t.Fatal("enqueue blocked when input queue was saturated")
	}
	w.abort()
}

func TestRunSSHExecInputOverflowTerminatesCleanly(t *testing.T) {
	work := t.TempDir()
	const id = "ovfl2345"
	saveTestManifest(t, id, work)

	for _, usePTY := range []bool{false, true} {
		mode := "pipe"
		if usePTY {
			mode = "pty"
		}
		t.Run(mode, func(t *testing.T) {
			cliConn, srvConn := net.Pipe()
			errCh := make(chan error, 1)
			go func() {
				errCh <- RunSSHExec(id, srvConn, srvConn)
				_ = srvConn.Close()
			}()
			defer cliConn.Close()

			w := proto.NewWriter(cliConn)
			r := bufio.NewReader(cliConn)
			argsBytes, _ := json.Marshal(api.SSHExecArgs{
				Command: "sleep 30",
				PTY:     usePTY,
				Cols:    80,
				Rows:    24,
			})
			if err := w.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: "exec", Args: argsBytes}); err != nil {
				t.Fatal(err)
			}
			f, err := proto.Read(r)
			if err != nil || f.Type != proto.TResponse {
				t.Fatalf("start response = %v, %v", f.Type, err)
			}

			gotErr := make(chan proto.Error, 1)
			gotEnd := make(chan proto.Ended, 1)
			readDone := make(chan struct{})
			go func() {
				defer close(readDone)
				for {
					fr, rerr := proto.Read(r)
					if rerr != nil {
						return
					}
					switch fr.Type {
					case proto.TError:
						var pe proto.Error
						if json.Unmarshal(fr.Payload, &pe) == nil {
							select {
							case gotErr <- pe:
							default:
							}
						}
					case proto.TEnded:
						var ed proto.Ended
						if json.Unmarshal(fr.Payload, &ed) == nil {
							select {
							case gotEnd <- ed:
							default:
							}
						}
						return
					default:
					}
				}
			}()

			// Flood past execInputMaxBytes (4 MiB) to a command that never reads stdin.
			// Include newlines so a canonical-mode PTY commits lines into the unread
			// kernel TTY read buffer and backpressures ptmx.Write instead of
			// discarding bytes past the 4095-byte canonical line limit.
			const overflowWaitTimeout = 15 * time.Second
			chunk := bytes.Repeat([]byte("z\n"), 32<<10)
			for range (execInputMaxBytes / len(chunk)) + 8 {
				if err := w.Write(proto.TInput, chunk); err != nil {
					break
				}
			}

			select {
			case pe := <-gotErr:
				if pe.Code != "input_overflow" {
					t.Fatalf("TError = %+v, want input_overflow", pe)
				}
			case <-time.After(overflowWaitTimeout):
				t.Fatalf("RunSSHExec(%s) did not report input_overflow on queue saturation", mode)
			}
			select {
			case ed := <-gotEnd:
				if ed.ExitCode == 0 {
					t.Fatalf("TEnded = %+v, want non-zero exit code", ed)
				}
			case <-time.After(overflowWaitTimeout):
				t.Fatalf("RunSSHExec(%s) did not send TEnded after overflow", mode)
			}
			<-readDone
			select {
			case err := <-errCh:
				var pe *proto.Error
				if !errors.As(err, &pe) || pe.Code != "input_overflow" {
					t.Fatalf("RunSSHExec(%s) err = %#v, want input_overflow", mode, err)
				}
			case <-time.After(overflowWaitTimeout):
				t.Fatalf("RunSSHExec(%s) did not exit after overflow", mode)
			}
		})
	}
}

func TestRunSSHExecJoinsInputPumpOnNetPipeWithoutClientClose(t *testing.T) {
	work := t.TempDir()
	const id = "join2345"
	saveTestManifest(t, id, work)

	cliConn, srvConn := net.Pipe()
	defer cliConn.Close()
	defer srvConn.Close()

	errCh := make(chan error, 1)
	go func() {
		errCh <- RunSSHExec(id, srvConn, srvConn)
	}()

	w := proto.NewWriter(cliConn)
	r := bufio.NewReader(cliConn)
	argsBytes, _ := json.Marshal(api.SSHExecArgs{
		Command: "printf done",
	})
	if err := w.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: "exec", Args: argsBytes}); err != nil {
		t.Fatal(err)
	}
	f, err := proto.Read(r)
	if err != nil || f.Type != proto.TResponse {
		t.Fatalf("start response = %v, %v", f.Type, err)
	}
	// Read frames until TEnded while deliberately keeping cliConn open.
	for {
		fr, rerr := proto.Read(r)
		if rerr != nil {
			t.Fatalf("read frame: %v", rerr)
		}
		if fr.Type == proto.TEnded {
			break
		}
	}
	// RunSSHExec must interrupt and join pumpSSHPipeInput via SetReadDeadline
	// without waiting for the client to close cliConn.
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("RunSSHExec on net.Pipe: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RunSSHExec leaked input pump on net.Pipe when client stayed open")
	}
}
