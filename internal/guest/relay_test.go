package guest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
)

type syncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuf) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf.Bytes()...)
}

func TestReadHolderEventsWaitsForStartReplyBeforeForwardingEnded(t *testing.T) {
	var wire syncBuf
	w := proto.NewWriter(&wire)
	r := &runner{
		ctlW:   w,
		stopCh: make(chan struct{}),
	}
	evR, evW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = evW.WriteString(`{"type":"started","holder_pid":10,"agent_pid":20,"cols":80,"rows":24}` + "\n")
	_, _ = evW.WriteString(`{"type":"ended","exit_code":3}` + "\n")
	_ = evW.Close()

	started := make(chan host.GuestEvent, 1)
	startReplied := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.readHolderEvents(context.Background(), "abcd2345", evR, started, startReplied)
	}()

	select {
	case ev, ok := <-started:
		if !ok || ev.Type != "started" || ev.AgentPID != 20 {
			t.Fatalf("started event = %+v (ok=%v), want started with AgentPID 20", ev, ok)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for started event")
	}

	// While startReplied is still open, ended must NOT be written onto ctl.
	time.Sleep(30 * time.Millisecond)
	if len(wire.Bytes()) != 0 {
		t.Fatalf("ctl received %d bytes before start reply was written", len(wire.Bytes()))
	}

	// Simulate handleCtlRequest writing the start TResponse, then releasing events.
	res, _ := json.Marshal(StartResp{HolderPID: 10, AgentPID: 20, Cols: 80, Rows: 24})
	if err := w.WriteJSON(proto.TResponse, proto.Response{ID: 1, OK: true, Result: res}); err != nil {
		t.Fatal(err)
	}
	close(startReplied)

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("readHolderEvents did not finish after pipe closed")
	}

	rd := bufio.NewReader(bytes.NewReader(wire.Bytes()))
	f1, err := proto.Read(rd)
	if err != nil || f1.Type != proto.TResponse {
		t.Fatalf("first frame = %v (%v), want TResponse", f1, err)
	}
	f2, err := proto.Read(rd)
	if err != nil || f2.Type != proto.TEvent {
		t.Fatalf("second frame = %v (%v), want TEvent", f2, err)
	}
	var ev Event
	if err := json.Unmarshal(f2.Payload, &ev); err != nil || ev.Type != "ended" || ev.ExitCode != 3 {
		t.Fatalf("second frame event = %+v (%v), want ended exit 3", ev, err)
	}
}

func TestReadHolderEventsDropsEventsOnStartFailed(t *testing.T) {
	var wire syncBuf
	r := &runner{
		ctlW:   proto.NewWriter(&wire),
		stopCh: make(chan struct{}),
	}
	evR, evW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = evW.WriteString(`{"type":"start_failed","reason":""}` + "\n")
	_, _ = evW.WriteString(`{"type":"ended","exit_code":1}` + "\n")
	_ = evW.Close()

	started := make(chan host.GuestEvent, 1)
	startReplied := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.readHolderEvents(context.Background(), "abcd2345", evR, started, startReplied)
	}()

	var ev host.GuestEvent
	select {
	case got, ok := <-started:
		if !ok {
			t.Fatal("started channel closed without start_failed event")
		}
		ev = got
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for start_failed event")
	}
	close(startReplied)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("readHolderEvents did not finish after start_failed")
	}
	if ev.Type != "start_failed" {
		t.Fatalf("event = %+v, want start_failed", ev)
	}
	if len(wire.Bytes()) != 0 {
		t.Fatalf("unexpected ctl frames after start_failed: %d bytes", len(wire.Bytes()))
	}
}

func TestServePutChownsAndChmodsOpenFDBeforeRename(t *testing.T) {
	tmp := t.TempDir()
	runDir := filepath.Join(tmp, "run")
	pasteDir := filepath.Join(runDir, "paste")
	if err := os.MkdirAll(pasteDir, 0o700); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(tmp, "victim.txt")
	if err := os.WriteFile(victim, []byte("root-secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(victim, 0o644); err != nil {
		t.Fatal(err)
	}

	payload := []byte("pasted-image-bytes")
	sumBytes := sha256.Sum256(payload)
	sumHex := hex.EncodeToString(sumBytes[:])
	finalPath := filepath.Join(pasteDir, sumHex[:12]+"-shot.png")

	// Pre-plant a symlink at the destination path pointing to victim.
	if err := os.Symlink(victim, finalPath); err != nil {
		t.Fatal(err)
	}

	origHook := putChownOpenFileHook
	t.Cleanup(func() { putChownOpenFileHook = origHook })

	var hookCalls int
	var hookPerm os.FileMode
	var finalWasStillSymlinkDuringChown bool
	putChownOpenFileHook = func(f *os.File) error {
		hookCalls++
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		hookPerm = fi.Mode().Perm()
		if lfi, lerr := os.Lstat(finalPath); lerr == nil && lfi.Mode()&os.ModeSymlink != 0 {
			finalWasStillSymlinkDuringChown = true
		}
		return nil
	}

	r := &runner{runDir: runDir, opts: RunOptions{MicroVM: true}}
	supConn, guestConn := net.Pipe()
	sup := link.New(supConn, link.Supervisor, link.Options{})
	gst := link.New(guestConn, link.Guest, link.Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		st, err := gst.Accept(ctx)
		if err == nil {
			r.servePut(ctx, st)
		}
	}()

	st, err := sup.Open(ctx, link.KindPut, PutHeader{
		Name:   "shot.png",
		Size:   int64(len(payload)),
		SHA256: sumHex,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.Write(payload)
	_ = st.CloseWrite()
	respBytes, _ := io.ReadAll(st)
	_ = st.Close()
	<-done
	_ = sup.Close()
	_ = gst.Close()

	var resp PutResp
	if err := json.Unmarshal(respBytes, &resp); err != nil || resp.Error != nil {
		t.Fatalf("servePut failed: %q err=%v", string(respBytes), err)
	}
	if hookCalls != 1 {
		t.Fatalf("putChownOpenFileHook calls = %d, want 1", hookCalls)
	}
	if hookPerm != 0o600 {
		t.Fatalf("fd mode during chown = %04o, want 0600", hookPerm)
	}
	if !finalWasStillSymlinkDuringChown {
		t.Fatal("expected chown on open temp fd to happen before finalPath rename")
	}
	lfi, err := os.Lstat(finalPath)
	if err != nil || !lfi.Mode().IsRegular() || lfi.Mode().Perm() != 0o600 {
		t.Fatalf("finalPath lstat = %v (%v), want regular 0600", lfi, err)
	}
	gotData, err := os.ReadFile(finalPath)
	if err != nil || !bytes.Equal(gotData, payload) {
		t.Fatalf("finalPath content = %q (%v), want %q", string(gotData), err, string(payload))
	}
	vfi, err := os.Stat(victim)
	if err != nil || vfi.Mode().Perm() != 0o644 {
		t.Fatalf("victim mode = %v (%v), want 0644", vfi, err)
	}
	gotVictim, err := os.ReadFile(victim)
	if err != nil || string(gotVictim) != "root-secret" {
		t.Fatalf("victim content = %q (%v), want root-secret", string(gotVictim), err)
	}
}

func TestServeHolderStopsOnContextCancel(t *testing.T) {
	tmp := t.TempDir()
	// Short socket path for Unix socket compatibility.
	sockPath := filepath.Join(tmp, "h.sock")
	if len(sockPath) > 90 {
		sockPath = filepath.Join(os.TempDir(), "ss-h-"+filepath.Base(tmp)+".sock")
		t.Cleanup(func() { _ = os.Remove(sockPath) })
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr == nil {
			accepted <- c
		}
	}()

	supConn, guestConn := net.Pipe()
	sup := link.New(supConn, link.Supervisor, link.Options{})
	gst := link.New(guestConn, link.Guest, link.Options{})
	defer func() {
		_ = sup.Close()
		_ = gst.Close()
	}()

	r := &runner{
		holders: map[string]*managedHolder{
			"s1": {sock: sockPath},
		},
	}

	streamCtx, streamCancel := context.WithCancel(context.Background())
	defer streamCancel()
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		st, aerr := gst.Accept(streamCtx)
		if aerr == nil {
			r.serveHolder(streamCtx, st)
		}
	}()

	openCtx, openCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer openCancel()
	supSt, err := sup.Open(openCtx, link.KindHolder, HolderHeader{Session: "s1"})
	if err != nil {
		t.Fatal(err)
	}
	defer supSt.Close()

	var holderConn net.Conn
	select {
	case holderConn = <-accepted:
		defer holderConn.Close()
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for serveHolder to dial holder socket")
	}

	// Cancel context while both ends are idle and open.
	streamCancel()

	select {
	case <-serveDone:
	case <-time.After(2 * time.Second):
		t.Fatal("serveHolder hung after context cancellation")
	}
}

func TestServePutAbortsStalledUploadOnTimeoutAndCancel(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		origTimeout := putStreamTimeout
		putStreamTimeout = 50 * time.Millisecond
		t.Cleanup(func() { putStreamTimeout = origTimeout })

		runDir := t.TempDir()
		r := &runner{runDir: runDir}
		supConn, guestConn := net.Pipe()
		sup := link.New(supConn, link.Supervisor, link.Options{})
		gst := link.New(guestConn, link.Guest, link.Options{})
		defer func() {
			_ = sup.Close()
			_ = gst.Close()
		}()

		done := make(chan struct{})
		go func() {
			defer close(done)
			st, err := gst.Accept(t.Context())
			if err == nil {
				r.servePut(t.Context(), st)
			}
		}()

		st, err := sup.Open(t.Context(), link.KindPut, PutHeader{
			Name: "stalled.bin",
			Size: 1024,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		_, _ = st.Write([]byte("partial"))

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("servePut did not abort stalled upload on timeout")
		}
		entries, err := os.ReadDir(filepath.Join(runDir, "paste"))
		if err != nil {
			t.Fatalf("readdir paste: %v", err)
		}
		if len(entries) != 0 {
			t.Fatalf("stalled upload left temp files behind: %v", entries)
		}
	})

	t.Run("cancel", func(t *testing.T) {
		runDir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(runDir, "paste"), 0o700); err != nil {
			t.Fatal(err)
		}
		r := &runner{runDir: runDir}
		supConn, guestConn := net.Pipe()
		sup := link.New(supConn, link.Supervisor, link.Options{})
		gst := link.New(guestConn, link.Guest, link.Options{})
		defer func() {
			_ = sup.Close()
			_ = gst.Close()
		}()

		putCtx, putCancel := context.WithCancel(t.Context())
		defer putCancel()
		accepted := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			st, err := gst.Accept(putCtx)
			if err == nil {
				close(accepted)
				r.servePut(putCtx, st)
			}
		}()

		st, err := sup.Open(t.Context(), link.KindPut, PutHeader{
			Name: "cancelled.bin",
			Size: 4096,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		_, _ = st.Write([]byte("partial"))
		<-accepted
		putCancel()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("servePut did not abort stalled upload on context cancel")
		}
		entries, err := os.ReadDir(filepath.Join(runDir, "paste"))
		if err != nil {
			t.Fatalf("readdir paste: %v", err)
		}
		if len(entries) != 0 {
			t.Fatalf("cancelled upload left temp files behind: %v", entries)
		}
	})
}
