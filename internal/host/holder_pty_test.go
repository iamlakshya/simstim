package host

import (
	"bytes"
	"context"
	"encoding/json"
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
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(root, "run"))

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
		id:       id,
		m:        &Manifest{Schema: 1, ID: id, Name: "pty-block"},
		ptmx:     ptmx,
		exited:   true, // agent already exited, descendant still holds tty open
		ptyOut:   ptyOut,
		log:      slog.New(slog.DiscardHandler),
		ring:     ring.New(4096),
		clients:  map[*hclient]struct{}{},
		readDone: make(chan struct{}),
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
				_, _ = h.writePTY(b)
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
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(root, "run"))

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
			readDone: make(chan struct{}),
			waitDone: make(chan struct{}),
		},
	}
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
	case <-h.life.readDone:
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
