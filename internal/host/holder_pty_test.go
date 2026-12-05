package host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/pty"
	"github.com/iamlakshya/simstim/internal/ring"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestHolderStopInterruptsBlockedPTYWrite(t *testing.T) {
	outsideSessionForTest(t)
	root := testhome.TempDir(t, "hpty")
	t.Setenv("HOME", root)
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	ptmx, tty, err := pty.Open()
	if err != nil {
		t.Fatalf("pty.Open: %v", err)
	}
	ptmx = promotePTYMaster(ptmx)
	defer ptmx.Close()
	defer tty.Close()

	const id = "ptystop1"
	if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
		t.Fatal(err)
	}
	ptyOut := make(chan []byte, ptyOutQueue)
	ptyOutStop := make(chan struct{})
	h := &Holder{
		id:      id,
		m:       &Manifest{Schema: 1, ID: id, Name: "pty-block"},
		ptmx:    ptmx,
		exited:  true, // agent already exited, descendant still holds tty open
		ptyOut:  ptyOut,
		log:     slog.New(slog.DiscardHandler),
		ring:    ring.New(4096),
		clients: map[*hclient]struct{}{},
		life: holderLifecycle{
			ptyOutStop: ptyOutStop,
			doneCh:     make(chan struct{}),
		},
	}

	writing := make(chan struct{})
	h.life.ptyOutWG.Add(1)
	go func() {
		defer h.life.ptyOutWG.Done()
		first := true
		for {
			select {
			case <-ptyOutStop:
				return
			case b := <-ptyOut:
				if first {
					first = false
					close(writing)
				}
				_ = h.writePTY(b)
			}
		}
	}()

	// Exceed N_TTY_BUF_SIZE (4 KiB) with newline-delimited lines so ptmx.Write blocks.
	ptyOut <- bytes.Repeat([]byte("x\n"), 16384)
	<-writing
	time.Sleep(40 * time.Millisecond)

	stopped := make(chan struct{})
	go func() {
		h.stop("killed by request", false)
		close(stopped)
	}()

	select {
	case <-stopped:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("Holder.stop hung while ptmx.Write was blocked")
	}
}

func TestHolderStopJoinsWaitLoopBeforeClosingGuestEvents(t *testing.T) {
	outsideSessionForTest(t)
	root := testhome.TempDir(t, "hwait")
	t.Setenv("HOME", root)
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	evR, evW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer evR.Close()

	const id = "waitjn01"
	guestDir := filepath.Join(root, "guest")
	if err := os.MkdirAll(guestDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(context.Background(), "/bin/sh", "-c", "sleep 30")
	ptmx, err := pty.Start(cmd)
	if err != nil {
		t.Fatalf("pty.Start: %v", err)
	}
	ptmx = promotePTYMaster(ptmx)
	defer ptmx.Close()

	h := &Holder{
		id:       id,
		m:        &Manifest{Schema: 1, ID: id, Name: "wait-join", Agent: AgentInfo{Kind: "shell"}},
		ptmx:     ptmx,
		cmd:      cmd,
		log:      slog.New(slog.DiscardHandler),
		ring:     ring.New(4096),
		clients:  map[*hclient]struct{}{},
		exitedCh: make(chan struct{}),
		readDone: make(chan struct{}),
		guest: &guestConfig{
			socket:       filepath.Join(guestDir, "s.sock"),
			hookSocket:   filepath.Join(guestDir, "h.sock"),
			manifestPath: filepath.Join(guestDir, "manifest.json"),
			logPath:      filepath.Join(guestDir, "holder.log"),
			events:       evW,
		},
		life: holderLifecycle{
			doneCh:   make(chan struct{}),
			waitDone: make(chan struct{}),
		},
	}
	h.life.proc.SetPID(cmd.Process.Pid)
	go h.readLoop()
	go h.waitLoop()

	h.stop("killed by request", false)

	// waitLoop and readLoop must already have finished before h.stop returns.
	select {
	case <-h.life.waitDone:
	default:
		t.Fatal("waitLoop was still running after Holder.stop returned")
	}
	select {
	case <-h.readDone:
	default:
		t.Fatal("readLoop was still running after Holder.stop returned")
	}

	raw, err := io.ReadAll(evR)
	if err != nil {
		t.Fatalf("read guest events: %v", err)
	}
	sawEnded := false
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		var ev GuestEvent
		if json.Unmarshal([]byte(line), &ev) == nil && ev.Type == "ended" {
			sawEnded = true
		}
	}
	if !sawEnded {
		t.Fatalf("guest events pipe missed terminal ended event before closeGuestEvents; got:\n%s", string(raw))
	}
}

func TestHolderWritePTYPreservesBytesAcrossBackpressureAndDeadline(t *testing.T) {
	ptmx, tty, err := pty.Open()
	if err != nil {
		t.Fatalf("pty.Open: %v", err)
	}
	ptmx = promotePTYMaster(ptmx)
	defer ptmx.Close()
	defer tty.Close()

	// Disable line-discipline echo/canonical mangling on the slave so we can
	// verify byte-exact delivery of raw pasted bytes.
	oldMax := holderPTYMaxBufferedBytes
	holderPTYMaxBufferedBytes = 8 << 10
	t.Cleanup(func() { holderPTYMaxBufferedBytes = oldMax })

	h := &Holder{
		id:      "ptyexact",
		ptmx:    ptmx,
		log:     slog.New(slog.DiscardHandler),
		clients: map[*hclient]struct{}{},
	}
	t.Cleanup(func() {
		h.closePTY()
		waitChanBounded(h.ptyWriterDone(), time.Second)
	})

	// Build a 48 KiB deterministic ASCII payload (larger than both the kernel
	// PTY buffer and the 8 KiB holder queue) using raw newlines/letters.
	var want bytes.Buffer
	for i := range 2048 {
		want.WriteByte(byte('a' + (i % 26)))
		if (i+1)%32 == 0 {
			want.WriteByte('\n')
		}
	}
	payload := want.Bytes()

	// Trigger a transient write deadline on ptmx while the slave is paused so
	// ptyWriteLoop observes a partial/timeout write and must retain the suffix.
	_ = ptmx.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))

	writeDone := make(chan error, 1)
	go func() {
		writeDone <- h.writePTYCancel(payload, nil)
	}()

	// Wait long enough for the transient write deadline to fire while slave is unread.
	time.Sleep(50 * time.Millisecond)

	// Now drain the slave completely and compare byte-for-byte.
	got := make([]byte, 0, len(payload))
	buf := make([]byte, 4096)
	_ = tty.SetReadDeadline(time.Now().Add(5 * time.Second))
	for len(got) < len(payload) {
		n, rerr := tty.Read(buf)
		if n > 0 {
			got = append(got, buf[:n]...)
		}
		if rerr != nil {
			t.Fatalf("read slave after %d/%d bytes: %v", len(got), len(payload), rerr)
		}
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("writePTYCancel: %v", err)
	}
	// PTY default OPOST/ICRNL may map \r; payload uses only a-z and \n (ONLCR only affects slave->master).
	if !bytes.Equal(got, payload) {
		t.Fatalf("delivered %d bytes != expected %d bytes (first diff around prefix)", len(got), len(payload))
	}

	// Enqueue ownership acquisition must respect both writePTY's timeout and
	// writePTYCancel's cancel channel while an attached writer waits for space.
	t.Run("cancellable_and_timed_enqueue_acquisition", func(t *testing.T) {
		ptmx2, tty2, err := pty.Open()
		if err != nil {
			t.Fatalf("pty.Open: %v", err)
		}
		ptmx2 = promotePTYMaster(ptmx2)
		defer ptmx2.Close()
		defer tty2.Close()

		oldMax2 := holderPTYMaxBufferedBytes
		oldTimeout := holderPTYWriteTimeout
		holderPTYMaxBufferedBytes = 4 << 10
		holderPTYWriteTimeout = 60 * time.Millisecond
		t.Cleanup(func() {
			holderPTYMaxBufferedBytes = oldMax2
			holderPTYWriteTimeout = oldTimeout
		})

		h2 := &Holder{
			id:      "ptyenq01",
			ptmx:    ptmx2,
			log:     slog.New(slog.DiscardHandler),
			clients: map[*hclient]struct{}{},
		}
		t.Cleanup(func() {
			h2.closePTY()
			waitChanBounded(h2.ptyWriterDone(), time.Second)
		})

		attachCancel := make(chan struct{})
		attachDone := make(chan error, 1)
		go func() {
			attachDone <- h2.writePTYCancel(bytes.Repeat([]byte("x\n"), 65536), attachCancel)
		}()

		// Wait until the attached writer owns enqueue and is blocked waiting for space.
		var blocked bool
		for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
			h2.life.ptyMu.Lock()
			blocked = h2.life.ptyQ.enqueuing && h2.life.ptyQ.space != nil
			h2.life.ptyMu.Unlock()
			if blocked {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if !blocked {
			t.Fatal("attached writer did not block holding enqueue ownership")
		}

		// A concurrent RPC send must time out within holderPTYWriteTimeout even
		// while waiting to acquire enqueue ownership.
		rpcErrCh := make(chan error, 1)
		go func() {
			rpcErrCh <- h2.writePTY([]byte("rpc"))
		}()
		select {
		case err := <-rpcErrCh:
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("writePTY while enqueue held = %v, want os.ErrDeadlineExceeded", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("writePTY blocked indefinitely waiting for enqueue ownership")
		}

		// A concurrent cancellable writer must abort promptly when cancel closes.
		cancel2 := make(chan struct{})
		cancelErrCh := make(chan error, 1)
		go func() {
			cancelErrCh <- h2.writePTYCancel([]byte("cancelled"), cancel2)
		}()
		var waiting bool
		for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
			h2.life.ptyMu.Lock()
			waiting = h2.life.ptyQ.enqueueFree != nil
			h2.life.ptyMu.Unlock()
			if waiting {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if !waiting {
			t.Fatal("second writer did not block waiting for enqueue ownership")
		}
		close(cancel2)
		select {
		case err := <-cancelErrCh:
			if err != nil {
				t.Fatalf("cancelled writePTYCancel = %v, want nil", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("cancelled writePTYCancel blocked indefinitely waiting for enqueue ownership")
		}

		close(attachCancel)
		select {
		case <-attachDone:
		case <-time.After(2 * time.Second):
			t.Fatal("attached writer did not exit after cancel")
		}
	})
}
