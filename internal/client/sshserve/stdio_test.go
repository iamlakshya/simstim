package sshserve

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"time"
)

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
	key, err := EnsureHostKey(t.TempDir())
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
