package microvm

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestDialVsockInterruptsOnCancelAndRejectsPostCancelOK(t *testing.T) {
	sock := filepath.Join(testhome.TempDir(t, "vsock-cancel"), "v.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	// 1. Stalled server: cancelling ctx mid-handshake must unblock promptly.
	accepted := make(chan struct{})
	release := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		close(accepted)
		<-release
		_ = c.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	go func() {
		<-accepted
		time.Sleep(40 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	conn, _, err := DialVsock(ctx, sock, DefaultVsockPort)
	elapsed := time.Since(start)
	close(release)
	if conn != nil {
		_ = conn.Close()
		t.Fatal("DialVsock returned non-nil conn after context cancellation")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("DialVsock cancelled err = %v, want context.Canceled", err)
	}
	if elapsed > 1*time.Second {
		t.Fatalf("DialVsock took %v to abort after cancel, want prompt interrupt", elapsed)
	}

	// 2. Late OK arriving after cancellation must never return a live connection.
	sock2 := filepath.Join(testhome.TempDir(t, "vsock-late"), "v.sock")
	ln2, err := net.Listen("unix", sock2)
	if err != nil {
		t.Fatalf("listen unix 2: %v", err)
	}
	defer ln2.Close()

	ctx2, cancel2 := context.WithCancel(context.Background())
	gotConnect := make(chan struct{})
	go func() {
		c, err := ln2.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = bufio.NewReader(c).ReadString('\n')
		close(gotConnect)
		<-ctx2.Done()
		_, _ = io.WriteString(c, "OK 9999\n")
		time.Sleep(50 * time.Millisecond)
	}()
	go func() {
		<-gotConnect
		cancel2()
	}()

	conn2, _, err := DialVsock(ctx2, sock2, DefaultVsockPort)
	if conn2 != nil {
		_ = conn2.Close()
		t.Fatal("DialVsock returned a live connection despite ctx being cancelled")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("DialVsock post-cancel err = %v, want context.Canceled", err)
	}
}

func TestDialVsockRetryInterruptsInFlightAttemptOnVMMExit(t *testing.T) {
	sock := filepath.Join(testhome.TempDir(t, "vsock-vmm"), "v.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	accepted := make(chan struct{})
	release := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		close(accepted)
		<-release
		_ = c.Close()
	}()

	vmmDone := make(chan struct{})
	go func() {
		<-accepted
		time.Sleep(40 * time.Millisecond)
		close(vmmDone)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	conn, _, err := DialVsockRetry(ctx, sock, DefaultVsockPort, 20*time.Millisecond, vmmDone)
	elapsed := time.Since(start)
	close(release)
	if conn != nil {
		_ = conn.Close()
		t.Fatal("DialVsockRetry returned non-nil conn after VMM exit")
	}
	if err == nil || !strings.Contains(err.Error(), "VMM exited") {
		t.Fatalf("DialVsockRetry err = %v, want VMM exited error", err)
	}
	if elapsed > 1*time.Second {
		t.Fatalf("DialVsockRetry took %v after vmmDone closed, want immediate cancel", elapsed)
	}
}

func TestDialVsockReplaysBufferedBytesAndValidatesPort(t *testing.T) {
	if _, _, err := DialVsock(context.Background(), "/nonexistent.sock", 0); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("DialVsock(port=0) = %v, want error with Try hint", err)
	}

	sock := filepath.Join(testhome.TempDir(t, "vsock-buf"), "v.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil || line != "CONNECT 1024\n" {
			return
		}
		_, _ = io.WriteString(c, "OK 5555\nhello-stream")
	}()

	conn, reply, err := DialVsock(context.Background(), sock, DefaultVsockPort)
	if err != nil {
		t.Fatalf("DialVsock: %v", err)
	}
	defer conn.Close()
	if reply != "OK 5555" {
		t.Fatalf("reply = %q, want OK 5555", reply)
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(got) != "hello-stream" {
		t.Fatalf("replayed payload = %q, want hello-stream", string(got))
	}
}
