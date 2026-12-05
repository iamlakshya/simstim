//go:build !windows

package client

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestLegacySSHCapProxyNoDeadlockOnEarlyReaderCloseAndCloseUnblocks(t *testing.T) {
	// 1. Early downstream stdout close (simulating git abort on fsck failure)
	// while fake ssh emits 512 KiB (> OS pipe buffer, < 10 MiB maxBytes) must
	// not deadlock: ssh must not inherit fd 4 on capped.fifo, so both the
	// wrapper and Close() finish promptly.
	fakeSSH := filepath.Join(t.TempDir(), "fake-ssh.sh")
	script := "#!/bin/sh\ndd if=/dev/zero bs=1024 count=512 2>/dev/null\n"
	if err := os.WriteFile(fakeSSH, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	proxy, err := startLegacySSHCapProxy(cancel, "box", ShellQuote(fakeSSH), 10<<20)
	if err != nil {
		t.Fatalf("startLegacySSHCapProxy: %v", err)
	}
	defer proxy.Close()

	cmd := exec.CommandContext(ctx, "sh", "-c", proxy.sshCmd+" host arg")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("Start wrapper: %v", err)
	}
	var head [16]byte
	if _, err := io.ReadFull(stdout, head[:]); err != nil {
		t.Fatalf("ReadFull(16): %v", err)
	}
	// Close downstream stdout immediately while fake-ssh still has ~512 KiB to send.
	if err := stdout.Close(); err != nil {
		t.Fatalf("stdout.Close: %v", err)
	}
	_ = cmd.Wait()
	if ctx.Err() != nil {
		t.Fatalf("wrapper deadlocked on early reader close until timeout: %v", ctx.Err())
	}
	if proxy.Exceeded() {
		t.Fatal("proxy reported Exceeded on payload below maxBytes")
	}
	closeDone := make(chan struct{})
	go func() {
		defer close(closeDone)
		proxy.Close()
	}()
	select {
	case <-closeDone:
	case <-time.After(3 * time.Second):
		t.Fatal("proxy.Close() hung after early reader close")
	}

	// 2. Even if an external holder keeps capped.fifo's read end open without
	// draining (leaving capW.Write blocked on a full FIFO), proxy.Close() must
	// unblock the proxy goroutine immediately via rawR/capW close.
	_, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	proxy2, err := startLegacySSHCapProxy(cancel2, "box", ShellQuote(fakeSSH), 10<<20)
	if err != nil {
		t.Fatalf("startLegacySSHCapProxy(2): %v", err)
	}
	capFIFO := filepath.Join(proxy2.tmpDir, "capped.fifo")
	rawFIFO := filepath.Join(proxy2.tmpDir, "raw.fifo")
	// Hold capped.fifo read end open without draining so capW.Write fills the FIFO and blocks.
	capHolder, err := os.OpenFile(capFIFO, os.O_RDONLY, 0)
	if err != nil {
		proxy2.Close()
		t.Fatalf("open capHolder: %v", err)
	}
	defer capHolder.Close()
	rawWriter, err := os.OpenFile(rawFIFO, os.O_WRONLY, 0)
	if err != nil {
		proxy2.Close()
		t.Fatalf("open rawWriter: %v", err)
	}
	defer rawWriter.Close()
	// Send handshake 'G' followed by enough data to fill capped.fifo (> 256 KiB).
	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		_, _ = rawWriter.Write([]byte{'G'})
		chunk := make([]byte, 64<<10)
		for range 8 {
			if _, werr := rawWriter.Write(chunk); werr != nil {
				return
			}
		}
	}()
	// Wait until the first chunk is written past the handshake before calling Close().
	if _, err := capHolder.Read(make([]byte, 1)); err != nil {
		t.Fatalf("capHolder.Read(1): %v", err)
	}

	closeDone2 := make(chan struct{})
	go func() {
		defer close(closeDone2)
		proxy2.Close()
	}()
	select {
	case <-closeDone2:
	case <-time.After(3 * time.Second):
		_ = capHolder.Close()
		_ = rawWriter.Close()
		t.Fatal("proxy2.Close() hung while capped.fifo holder kept capW.Write blocked")
	}
	_ = capHolder.Close()
	_ = rawWriter.Close()
	<-writeDone
}
