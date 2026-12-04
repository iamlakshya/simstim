package sshserve

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client/sshconfig"
)

func TestServeStdioExplicitStreams(t *testing.T) {
	t.Parallel()
	key, err := sshconfig.EnsureHostKey(t.TempDir())
	if err != nil {
		t.Fatalf("EnsureHostKey: %v", err)
	}
	c2sR, c2sW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer c2sR.Close()
	defer c2sW.Close()
	s2cR, s2cW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer s2cR.Close()
	defer s2cW.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- ServeStdio(ctx, c2sR, s2cW, key, &fakeBackend{})
	}()

	cliConn := &stdioConn{r: s2cR, w: c2sW}
	cconn, chans, reqs, err := ssh.NewClientConn(cliConn, "s.h."+brand.Name, &ssh.ClientConfig{
		User:            "agent",
		HostKeyCallback: ssh.FixedHostKey(key.PublicKey()),
	})
	if err != nil {
		t.Fatalf("NewClientConn over ServeStdio: %v", err)
	}
	cli := ssh.NewClient(cconn, chans, reqs)
	sess, err := cli.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	var stderr bytes.Buffer
	sess.Stderr = &stderr
	err = sess.Run("fail42")
	var exitErr *ssh.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitStatus() != 42 || stderr.String() != "boom\n" {
		t.Fatalf("ServeStdio exec fail42 = (%v, stderr=%q), want exit 42", err, stderr.String())
	}
	_ = sess.Close()
	_ = cli.Close()
	_ = c2sR.Close()
	cancel()
	<-done
}

func TestStdioConnDeadlinesReportErrNoDeadline(t *testing.T) {
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()

	conn := &stdioConn{r: pr, w: pw}
	if err := conn.SetReadDeadline(time.Now().Add(time.Second)); !errors.Is(err, os.ErrNoDeadline) {
		t.Fatalf("SetReadDeadline on io.Pipe = %v, want os.ErrNoDeadline", err)
	}
	if err := conn.SetWriteDeadline(time.Now().Add(time.Second)); !errors.Is(err, os.ErrNoDeadline) {
		t.Fatalf("SetWriteDeadline on io.Pipe = %v, want os.ErrNoDeadline", err)
	}
	if err := conn.SetDeadline(time.Now().Add(time.Second)); !errors.Is(err, os.ErrNoDeadline) {
		t.Fatalf("SetDeadline on io.Pipe = %v, want os.ErrNoDeadline", err)
	}
}

func TestServeStdioRejectsNonInterruptibleReader(t *testing.T) {
	key, err := sshconfig.EnsureHostKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c2sR, c2sW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer c2sR.Close()
	defer c2sW.Close()

	old := handshakeTimeout
	handshakeTimeout = 50 * time.Millisecond
	t.Cleanup(func() { handshakeTimeout = old })

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- ServeStdio(ctx, bufio.NewReader(c2sR), io.Discard, key, &fakeBackend{})
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("ServeStdio accepted non-closable bufio.Reader, want error")
		}
		if errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("ServeStdio timed out instead of rejecting non-interruptible reader: %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		_ = c2sW.Close()
		t.Fatal("ServeStdio blocked on non-closable bufio.Reader instead of rejecting it")
	}

	// Nil streams stay accepted and exit cleanly on immediate EOF.
	if err := ServeStdio(context.Background(), nil, &bytes.Buffer{}, key, &fakeBackend{}); err != nil {
		t.Fatalf("ServeStdio(nil, ...) = %v, want nil", err)
	}
}

func TestServeStdioCancelUnblocksBlockedRead(t *testing.T) {
	key, err := sshconfig.EnsureHostKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	t.Run("pre-handshake with peer holding stdin open", func(t *testing.T) {
		c2sR, c2sW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer c2sW.Close()
		s2cR, s2cW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer s2cR.Close()

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- ServeStdio(ctx, c2sR, s2cW, key, &fakeBackend{})
		}()
		time.Sleep(20 * time.Millisecond)
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("ServeStdio = %v, want context.Canceled", err)
			}
		case <-time.After(2 * time.Second):
			_ = c2sR.Close()
			t.Fatal("ServeStdio stayed blocked on stdin read after cancel")
		}
	})

	t.Run("post-handshake with peer holding stdin open", func(t *testing.T) {
		c2sR, c2sW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer c2sW.Close()
		s2cR, s2cW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer s2cR.Close()

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- ServeStdio(ctx, c2sR, s2cW, key, &fakeBackend{})
		}()

		cliConn := &stdioConn{r: s2cR, w: c2sW}
		cconn, chans, reqs, err := ssh.NewClientConn(cliConn, "s.h."+brand.Name, &ssh.ClientConfig{
			User:            "agent",
			HostKeyCallback: ssh.FixedHostKey(key.PublicKey()),
		})
		if err != nil {
			t.Fatalf("NewClientConn: %v", err)
		}
		cli := ssh.NewClient(cconn, chans, reqs)
		defer cli.Close()
		// Wait until the server is past handshake and actively serving requests.
		if _, _, err := cli.SendRequest("ping@test", true, nil); err != nil {
			t.Fatalf("SendRequest(ping): %v", err)
		}

		// Cancel without closing c2sW or c2sR from the test.
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("ServeStdio post-handshake cancel = %v, want nil", err)
			}
		case <-time.After(2 * time.Second):
			_ = c2sR.Close()
			t.Fatal("ServeStdio hung post-handshake after cancel")
		}
	})
}

type uncomparableRWC struct {
	closed *atomic.Int32
	tag    []byte
}

func (u uncomparableRWC) Read([]byte) (int, error)    { return 0, io.EOF }
func (u uncomparableRWC) Write(p []byte) (int, error) { return len(p), nil }
func (u uncomparableRWC) Close() error {
	u.closed.Add(1)
	return nil
}

type ifaceFieldRWC struct {
	closed *atomic.Int32
	meta   any
}

func (u ifaceFieldRWC) Read([]byte) (int, error)    { return 0, io.EOF }
func (u ifaceFieldRWC) Write(p []byte) (int, error) { return len(p), nil }
func (u ifaceFieldRWC) Close() error {
	u.closed.Add(1)
	return nil
}

func TestStdioConnCloseUncomparableReadWriteCloser(t *testing.T) {
	key, err := sshconfig.EnsureHostKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	t.Run("slice field", func(t *testing.T) {
		var closed atomic.Int32
		rw := uncomparableRWC{closed: &closed, tag: []byte("uncomparable")}
		conn := &stdioConn{r: rw, w: rw}
		if err := conn.Close(); err != nil {
			t.Fatalf("stdioConn.Close on uncomparable ReadWriteCloser: %v", err)
		}
		if got := closed.Load(); got == 0 {
			t.Fatalf("uncomparable ReadWriteCloser was never closed")
		}

		var serveClosed atomic.Int32
		rw2 := uncomparableRWC{closed: &serveClosed, tag: []byte("serve")}
		if err := ServeStdio(context.Background(), rw2, rw2, key, &fakeBackend{}); err != nil {
			t.Fatalf("ServeStdio on uncomparable ReadWriteCloser: %v", err)
		}
		if got := serveClosed.Load(); got == 0 {
			t.Fatalf("ServeStdio did not close uncomparable ReadWriteCloser")
		}
	})

	t.Run("interface field holding uncomparable slice", func(t *testing.T) {
		var closed atomic.Int32
		rw := ifaceFieldRWC{closed: &closed, meta: []byte("uncomparable")}
		conn := &stdioConn{r: rw, w: rw}
		if err := conn.Close(); err != nil {
			t.Fatalf("stdioConn.Close on interface-wrapped uncomparable stream: %v", err)
		}
		if got := closed.Load(); got == 0 {
			t.Fatalf("interface-wrapped uncomparable stream was never closed")
		}

		var serveClosed atomic.Int32
		rw2 := ifaceFieldRWC{closed: &serveClosed, meta: []byte("serve")}
		if err := ServeStdio(context.Background(), rw2, rw2, key, &fakeBackend{}); err != nil {
			t.Fatalf("ServeStdio on interface-wrapped uncomparable stream: %v", err)
		}
		if got := serveClosed.Load(); got == 0 {
			t.Fatalf("ServeStdio did not close interface-wrapped uncomparable stream")
		}
	})

	t.Run("interface field holding comparable value closes once", func(t *testing.T) {
		var closed atomic.Int32
		rw := ifaceFieldRWC{closed: &closed, meta: "comparable"}
		conn := &stdioConn{r: rw, w: rw}
		if err := conn.Close(); err != nil {
			t.Fatalf("stdioConn.Close on comparable interface-field stream: %v", err)
		}
		if got := closed.Load(); got != 1 {
			t.Fatalf("comparable interface-field stream closed %d times, want 1", got)
		}
	})
}
