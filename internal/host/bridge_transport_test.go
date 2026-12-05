package host

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
)

type failAfterFirstWriter struct {
	mu      sync.Mutex
	writes  int
	failErr error
}

func (w *failAfterFirstWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.writes++
	if w.writes == 1 {
		return len(p), nil // allow THello
	}
	return 0, w.failErr
}

func TestBridgeFailTransportUnblocksRunBridgeAndClearsRelayHolder(t *testing.T) {
	tmp := testhome.TempDir(t, "brfail")
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	inR, inW := io.Pipe()
	defer inW.Close()

	fw := &failAfterFirstWriter{failErr: errors.New("broken stdout")}
	done := make(chan error, 1)
	go func() {
		done <- RunBridge(inR, fw)
	}()

	cw := proto.NewWriter(inW)
	if err := cw.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "client"}); err != nil {
		t.Fatal(err)
	}
	// Send an async OpLs whose reply hits fw and calls failTransport().
	if err := cw.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: api.OpLs}); err != nil {
		t.Fatal(err)
	}

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("RunBridge returned nil after stdout write failure, want error")
		}
	case <-time.After(2 * time.Second):
		_ = inW.Close()
		t.Fatal("RunBridge stayed blocked in proto.Read after async failTransport()")
	}

	// Verify relayHolder write error clears b.holder and b.hw under b.mu.
	c1, c2 := net.Pipe()
	defer c2.Close()
	b := &bridge{
		w:   proto.NewWriter(&failAfterFirstWriter{writes: 1, failErr: errors.New("dead client")}),
		log: slog.New(slog.DiscardHandler),
	}
	b.holder, b.hw = c1, proto.NewWriter(c1)
	b.wg.Add(1)
	go b.relayHolder(c1, bufio.NewReader(c1))
	_ = proto.NewWriter(c2).Write(proto.TOutput, []byte("hello"))
	b.wg.Wait()
	b.mu.Lock()
	holder, hw := b.holder, b.hw
	b.mu.Unlock()
	if holder != nil || hw != nil {
		t.Fatalf("relayHolder write error left stale holder=%v hw=%v", holder, hw)
	}

	// Verify RunBridge exits cleanly on stdin EOF even when an async reply is
	// blocked writing to an unread stdout pipe (Codex #3).
	inR2, inW2 := io.Pipe()
	outR2, outW2 := io.Pipe()
	defer outR2.Close()
	done2 := make(chan error, 1)
	go func() {
		done2 <- RunBridge(inR2, outW2)
	}()
	cw2 := proto.NewWriter(inW2)
	if err := cw2.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "client"}); err != nil {
		t.Fatal(err)
	}
	if f, err := proto.Read(bufio.NewReader(outR2)); err != nil || f.Type != proto.THello {
		t.Fatalf("hello = %v, %v", f.Type, err)
	}
	// Stop reading outR2 so the OpLs reply blocks in outW2.Write holding b.wmu,
	// then close stdin to trigger bridge shutdown.
	if err := cw2.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: api.OpLs}); err != nil {
		t.Fatal(err)
	}
	_ = inW2.Close()
	select {
	case <-done2:
	case <-time.After(2 * time.Second):
		_ = outR2.Close()
		t.Fatal("RunBridge deadlocked on b.wmu during shutdown with unread stdout")
	}

	// Verify forward bounds writes to a non-reading holder and clears/reports
	// the broken attachment (Codex #4).
	origHolderTO := bridgeHolderWriteTimeout
	bridgeHolderWriteTimeout = 30 * time.Millisecond
	t.Cleanup(func() { bridgeHolderWriteTimeout = origHolderTO })

	hc1, hc2 := net.Pipe()
	defer hc2.Close()
	var errOut bytes.Buffer
	bf := &bridge{
		w:   proto.NewWriter(&errOut),
		log: slog.New(slog.DiscardHandler),
	}
	bf.holder, bf.hw = hc1, proto.NewWriter(hc1)
	if ferr := bf.forward(proto.Frame{Type: proto.TInput, Payload: []byte("abc")}); ferr == nil {
		t.Fatal("forward to non-reading holder returned nil, want timeout error")
	}
	bf.mu.Lock()
	remHolder, remHW := bf.holder, bf.hw
	bf.mu.Unlock()
	if remHolder != nil || remHW != nil {
		t.Fatalf("failed forward left holder=%v hw=%v", remHolder, remHW)
	}
	if ef, rerr := proto.Read(bufio.NewReader(&errOut)); rerr != nil || ef.Type != proto.TError {
		t.Fatalf("failed forward client frame = (%v, %v), want TError", ef.Type, rerr)
	}
}

func TestHandlePortGrantRoutesSecondarySessionToPrimarySandboxRoot(t *testing.T) {
	tmp := testhome.TempDir(t, "portroot")
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	primaryID := NewID()
	childID := NewID()
	primary := &Manifest{
		Schema: 1,
		ID:     primaryID,
		Name:   "primary",
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	child := &Manifest{
		Schema:    1,
		ID:        childID,
		Name:      "child",
		SandboxOf: primaryID,
		Wall:      &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := primary.Save(); err != nil {
		t.Fatal(err)
	}
	if err := child.Save(); err != nil {
		t.Fatal(err)
	}

	// Listen ONLY on primaryID's socket (simulating a stopped child session whose
	// child socket was removed while the primary sandbox supervisor is running).
	sock := paths.Socket(primaryID)
	if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	gotOp := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		w := proto.NewWriter(conn)
		for {
			f, err := proto.Read(r)
			if err != nil {
				return
			}
			switch f.Type {
			case proto.THello:
				_ = w.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Role: "supervisor"})
			case proto.TRequest:
				var req proto.Request
				_ = json.Unmarshal(f.Payload, &req)
				gotOp <- req.Op
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{"granted":true}`)})
				return
			default:
			}
		}
	}()

	var out bytes.Buffer
	b := &bridge{w: proto.NewWriter(&out), log: slog.New(slog.DiscardHandler)}
	rawArgs, _ := json.Marshal(api.PortGrantArgs{ID: childID, Port: 8080, Lease: "l1"})
	b.handlePortGrant(proto.Request{ID: 7, Op: api.OpPortRevoke, Args: rawArgs})

	f, err := proto.Read(bufio.NewReader(&out))
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	var resp proto.Response
	if err := json.Unmarshal(f.Payload, &resp); err != nil {
		t.Fatalf("unmarshal reply: %v", err)
	}
	if !resp.OK {
		t.Fatalf("handlePortGrant on secondary session failed: %+v", resp.Error)
	}
	select {
	case op := <-gotOp:
		if op != api.OpPortRevoke {
			t.Fatalf("primary socket got op %q, want %q", op, api.OpPortRevoke)
		}
	case <-time.After(time.Second):
		t.Fatal("primary sandbox socket did not receive port.revoke")
	}
}

func TestDecodeBoundedJSONInterruptsAndJoinsOnTimeout(t *testing.T) {
	// 1. io.PipeReader (io.Closer without SetReadDeadline): timeout closes the
	// reader and joins the goroutine before returning so late writes fail.
	pr, pw := io.Pipe()
	defer pw.Close()
	var dst map[string]any
	err := decodeBoundedJSON(pr, 1024, 30*time.Millisecond, &dst)
	if !errors.Is(err, errRequestTimeout) {
		t.Fatalf("decodeBoundedJSON(io.Pipe timeout) = %v, want errRequestTimeout", err)
	}
	if _, werr := pw.Write([]byte(`{"late":1}`)); !errors.Is(werr, io.ErrClosedPipe) {
		t.Fatalf("write after timeout = %v, want io.ErrClosedPipe (leaked reader consumed post-timeout bytes)", werr)
	}

	// 2. net.Pipe (supports SetReadDeadline): runs synchronously without racing
	// SetReadDeadline reset.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	err = decodeBoundedJSON(c1, 1024, 30*time.Millisecond, &dst)
	if !errors.Is(err, errRequestTimeout) {
		t.Fatalf("decodeBoundedJSON(net.Pipe timeout) = %v, want errRequestTimeout", err)
	}
}

func TestRunBridgePropagatesStreamResponseTransportError(t *testing.T) {
	setupEnv := func(t *testing.T) {
		t.Helper()
		tmp := testhome.TempDir(t, "brstr")
		t.Setenv("HOME", tmp)
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "config"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
		t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
		t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	}

	t.Run("link_stream_events_watch", func(t *testing.T) {
		setupEnv(t)
		inR, inW := io.Pipe()
		defer inW.Close()

		wantErr := errors.New("broken stream stdout")
		fw := &failAfterFirstWriter{failErr: wantErr}
		done := make(chan error, 1)
		go func() {
			done <- RunBridge(inR, fw)
		}()

		cw := proto.NewWriter(inW)
		if err := cw.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "client"}); err != nil {
			t.Fatal(err)
		}
		if err := cw.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: api.OpEventsWatch}); err != nil {
			t.Fatal(err)
		}

		select {
		case err := <-done:
			if !errors.Is(err, wantErr) {
				t.Fatalf("RunBridge(events.watch write error) = %v, want %v", err, wantErr)
			}
		case <-time.After(2 * time.Second):
			_ = inW.Close()
			t.Fatal("RunBridge did not exit after serveBridgeLinkStream TResponse write failure")
		}
	})

	t.Run("supervisor_stream_exec", func(t *testing.T) {
		setupEnv(t)
		sid := NewID()
		m := &Manifest{
			Schema: 1,
			ID:     sid,
			Name:   "walled-exec",
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
		}
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}
		sock := paths.Socket(sid)
		if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			r := bufio.NewReader(conn)
			w := proto.NewWriter(conn)
			for {
				f, err := proto.Read(r)
				if err != nil {
					return
				}
				switch f.Type {
				case proto.THello:
					_ = w.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Role: "supervisor"})
				case proto.TRequest:
					var req proto.Request
					_ = json.Unmarshal(f.Payload, &req)
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true})
					return
				default:
				}
			}
		}()

		inR, inW := io.Pipe()
		defer inW.Close()

		wantErr := errors.New("broken exec stream stdout")
		fw := &failAfterFirstWriter{failErr: wantErr}
		done := make(chan error, 1)
		go func() {
			done <- RunBridge(inR, fw)
		}()

		cw := proto.NewWriter(inW)
		if err := cw.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "client"}); err != nil {
			t.Fatal(err)
		}
		argsRaw, _ := json.Marshal(api.SessionStreamArgs{ID: sid})
		if err := cw.WriteJSON(proto.TRequest, proto.Request{ID: 2, Op: api.OpExec, Args: argsRaw}); err != nil {
			t.Fatal(err)
		}

		select {
		case err := <-done:
			if !errors.Is(err, wantErr) {
				t.Fatalf("RunBridge(serveStream write error) = %v, want %v", err, wantErr)
			}
		case <-time.After(2 * time.Second):
			_ = inW.Close()
			t.Fatal("RunBridge did not exit after serveStream TResponse write failure")
		}
	})
}
