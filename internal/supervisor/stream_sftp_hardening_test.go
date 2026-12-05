package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestHandleStreamRequestTracksPortGuestStreamAndRefusesOnRevoke(t *testing.T) {
	home := testhome.TempDir(t, "prt-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	const id = "prt12345"
	m := &host.Manifest{Schema: 1, ID: id, Name: "port-stream", Agent: host.AgentInfo{Kind: "shell"}}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	aud, err := openAuditLog(paths.AuditLog(id))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	supConn, guestConn := net.Pipe()
	supLink := link.New(supConn, link.Supervisor, link.Options{})
	guestLink := link.New(guestConn, link.Guest, link.Options{})
	t.Cleanup(func() {
		_ = supLink.Close()
		_ = guestLink.Close()
	})

	guestStCh := make(chan *link.Stream, 1)
	go func() {
		if st, err := guestLink.Accept(context.Background()); err == nil {
			guestStCh <- st
		}
	}()

	sup := &Supervisor{
		id:         id,
		log:        slog.New(slog.DiscardHandler),
		audit:      aud,
		m:          m,
		sessions:   map[string]*sandboxSession{id: {id: id, m: m}},
		link:       supLink,
		portGrants: map[int]*portGrant{},
	}

	// Open a live port grant for port 8080.
	if _, perr := sup.grantPort(8080); perr != nil {
		t.Fatalf("grantPort: %+v", perr)
	}
	t.Cleanup(func() { sup.closeAllPorts() })

	cliConn, supSide := net.Pipe()
	defer cliConn.Close()
	defer supSide.Close()

	rawArgs, _ := json.Marshal(api.PortStreamArgs{ID: id, Port: 8080})
	handlerDone := make(chan bool, 1)
	go func() {
		handlerDone <- sup.handleStreamRequest(id, supSide, bufio.NewReader(supSide), proto.NewWriter(supSide), proto.Request{
			ID:   1,
			Op:   api.OpPort,
			Args: rawArgs,
		})
	}()

	// Read OK response on client side and establish bridge link stream.
	cliR := bufio.NewReader(cliConn)
	rf, err := proto.Read(cliR)
	if err != nil || rf.Type != proto.TResponse {
		t.Fatalf("read response: f=%+v err=%v", rf, err)
	}
	var resp proto.Response
	if err := json.Unmarshal(rf.Payload, &resp); err != nil || !resp.OK {
		t.Fatalf("port stream resp = %+v (err=%v), want OK", resp, err)
	}
	cliLink := link.New(&bufferedConn{Conn: cliConn, r: cliR}, link.Guest, link.Options{
		AllowVersionMismatch: true,
		MaxSupervisorStreams: 4,
		MaxGuestStreams:      1,
	})
	defer cliLink.Close()
	cliSt, err := cliLink.Accept(context.Background())
	if err != nil {
		t.Fatalf("cliLink.Accept: %v", err)
	}
	defer cliSt.Close()

	guestSt := <-guestStCh
	defer guestSt.Close()

	// Start reading from guestSt, then revoke the grant: guestSt must see link.ErrRefused immediately.
	readErrCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 32)
		_, rerr := guestSt.Read(buf)
		readErrCh <- rerr
	}()

	sup.forceRevokePort(8080, false)

	select {
	case rerr := <-readErrCh:
		if !errors.Is(rerr, link.ErrRefused) {
			t.Fatalf("guestSt.Read after port revoke = %v, want link.ErrRefused", rerr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("guestSt did not receive immediate CloseRefused on port grant revocation")
	}

	select {
	case <-handlerDone:
	case <-time.After(2 * time.Second):
		t.Fatal("handleStreamRequest did not exit after port grant revocation")
	}
}

func TestHandleSSHOpenRejectsMalformedUnknownAndCrossChild(t *testing.T) {
	home := testhome.TempDir(t, "sho-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	const (
		primaryID = "shp12345"
		childA    = "sha12345"
		childB    = "shb12345"
	)
	pm := &host.Manifest{Schema: 1, ID: primaryID, Name: "primary", Agent: host.AgentInfo{Kind: "shell"}}
	ca := &host.Manifest{Schema: 1, ID: childA, SandboxOf: primaryID, Name: "child-a", Agent: host.AgentInfo{Kind: "shell"}}
	cb := &host.Manifest{Schema: 1, ID: childB, SandboxOf: primaryID, Name: "child-b", Agent: host.AgentInfo{Kind: "shell"}}
	aud, err := openAuditLog(paths.AuditLog(primaryID))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	sup := &Supervisor{
		id:    primaryID,
		log:   slog.New(slog.DiscardHandler),
		audit: aud,
		m:     pm,
		sessions: map[string]*sandboxSession{
			primaryID: {id: primaryID, m: pm},
			childA:    {id: childA, m: ca},
			childB:    {id: childB, m: cb},
		},
	}

	cases := []struct {
		name      string
		sessionID string
		args      json.RawMessage
		wantCode  string
	}{
		{name: "malformed json", sessionID: childA, args: json.RawMessage(`{malformed`), wantCode: "bad_request"},
		{name: "unknown id", sessionID: childA, args: json.RawMessage(`{"id":"ffffffff"}`), wantCode: "not_found"},
		{name: "cross child", sessionID: childA, args: json.RawMessage(`{"id":"` + childB + `"}`), wantCode: "not_found"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			done := sup.handleSSHOpen(tc.sessionID, bufio.NewReader(bytes.NewReader(nil)), proto.NewWriter(&buf), proto.Request{
				ID:   1,
				Op:   api.OpSSHOpen,
				Args: tc.args,
			})
			if done {
				t.Fatalf("handleSSHOpen returned done=true for %s, want false", tc.name)
			}
			resp := readSingleResp(t, &buf)
			if resp.OK || resp.Error == nil || resp.Error.Code != tc.wantCode {
				t.Fatalf("%s resp = %+v, want error code %q", tc.name, resp, tc.wantCode)
			}
		})
	}
	if got := sup.sshOpen.Load(); got != 0 {
		t.Fatalf("sshOpen = %d after rejected requests, want 0", got)
	}
}

type blockingStdioWriter struct {
	entered chan struct{}
	release chan struct{}
}

func (b *blockingStdioWriter) Write(p []byte) (int, error) {
	select {
	case <-b.entered:
	default:
		close(b.entered)
	}
	<-b.release
	return 0, io.ErrClosedPipe
}

func TestStdioNetConnInterruptsBlockedWriteEnforcesDeadlinesAndJoinsPumps(t *testing.T) {
	t.Run("close_unblocks_cliLink_and_joins_pumps", func(t *testing.T) {
		pr, pw := io.Pipe()
		bw := &blockingStdioWriter{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		cancelRead := func() {
			_ = pw.Close()
			_ = pr.Close()
		}
		cancelWrite := func() {
			close(bw.release)
		}

		conn := newStdioNetConnWithCancel(bufio.NewReader(pr), bw, cancelRead, cancelWrite)
		cliLink := link.New(conn, link.Supervisor, link.Options{
			Opener:               link.BridgeOpener(),
			AllowVersionMismatch: true,
		})

		// Open triggers writeLoop -> conn.Write -> bw.Write (which blocks).
		openCtx, openCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		go func() {
			_, _ = cliLink.Open(openCtx, link.KindSFTP, nil)
		}()

		select {
		case <-bw.entered:
		case <-time.After(2 * time.Second):
			openCancel()
			t.Fatal("writeLoop never entered blocking writer")
		}
		openCancel()

		closeDone := make(chan error, 1)
		go func() {
			closeDone <- cliLink.Close()
		}()

		select {
		case <-closeDone:
		case <-time.After(2 * time.Second):
			t.Fatal("cliLink.Close hung on blocked stdioNetConn writer")
		}

		// Both internal pumps must have been joined by Close.
		select {
		case <-conn.readDone:
		default:
			t.Fatal("read pump still running after Close")
		}
		select {
		case <-conn.writeDone:
		default:
			t.Fatal("write pump still running after Close")
		}
	})

	t.Run("read_and_write_deadlines_are_enforced", func(t *testing.T) {
		pr, pw := io.Pipe()
		bw := &blockingStdioWriter{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		conn := newStdioNetConnWithCancel(bufio.NewReader(pr), bw, func() {
			_ = pw.Close()
			_ = pr.Close()
		}, func() {
			close(bw.release)
		})
		defer conn.Close()

		if err := conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
			t.Fatalf("SetReadDeadline: %v", err)
		}
		buf := make([]byte, 8)
		if _, err := conn.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Read with deadline = %v, want os.ErrDeadlineExceeded", err)
		}

		if err := conn.SetWriteDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
			t.Fatalf("SetWriteDeadline: %v", err)
		}
		if _, err := conn.Write([]byte("hello")); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Write with deadline = %v, want os.ErrDeadlineExceeded", err)
		}
	})

	t.Run("close_bounds_stuck_cancel_callback_so_teardown_never_wedges", func(t *testing.T) {
		oldWait := stdioCloseJoinWaitForTest
		stdioCloseJoinWaitForTest = 40 * time.Millisecond
		t.Cleanup(func() { stdioCloseJoinWaitForTest = oldWait })

		pr, pw := io.Pipe()
		bw := &blockingStdioWriter{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		t.Cleanup(func() {
			_ = pw.Close()
			_ = pr.Close()
			close(bw.release)
		})

		conn := newStdioNetConnWithCancel(bufio.NewReader(pr), bw, func() {}, func() {})
		go func() {
			_, _ = conn.Write([]byte("blocked"))
		}()
		select {
		case <-bw.entered:
		case <-time.After(time.Second):
			t.Fatal("writer pump did not enter blocking write")
		}

		start := time.Now()
		if err := conn.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("Close took %v with stuck cancel callbacks, want bounded exit", elapsed)
		}
	})
}
