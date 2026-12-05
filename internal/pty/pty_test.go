//go:build linux || darwin

package pty

import (
	"bytes"
	"context"
	"io"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

//go:noinline
func growStack(depth int) byte {
	var buf [512]byte
	if depth > 0 {
		buf[0] = growStack(depth - 1)
	}
	return buf[0]
}

func TestOpenAndRoundTrip(t *testing.T) {
	ptmx, tty, err := Open()
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer ptmx.Close()
	defer tty.Close()

	if _, err := tty.Write([]byte("hello-pty\n")); err != nil {
		t.Fatalf("tty.Write: %v", err)
	}
	_ = ptmx.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 64)
	n, err := ptmx.Read(buf)
	if err != nil {
		t.Fatalf("ptmx.Read: %v", err)
	}
	if !strings.Contains(string(buf[:n]), "hello-pty") {
		t.Fatalf("ptmx.Read = %q, want hello-pty", string(buf[:n]))
	}
}

func TestSetsizeGetsizeAndInheritSize(t *testing.T) {
	ptmx1, tty1, err := Open()
	if err != nil {
		t.Fatalf("Open 1: %v", err)
	}
	defer ptmx1.Close()
	defer tty1.Close()

	want := &Winsize{Rows: 42, Cols: 132, X: 1056, Y: 672}
	if err := Setsize(ptmx1, want); err != nil {
		t.Fatalf("Setsize: %v", err)
	}
	got, err := GetsizeFull(tty1)
	if err != nil {
		t.Fatalf("GetsizeFull: %v", err)
	}
	if *got != *want {
		t.Fatalf("GetsizeFull = %+v, want %+v", *got, *want)
	}

	ptmx2, tty2, err := Open()
	if err != nil {
		t.Fatalf("Open 2: %v", err)
	}
	defer ptmx2.Close()
	defer tty2.Close()

	if err := InheritSize(tty1, ptmx2); err != nil {
		t.Fatalf("InheritSize: %v", err)
	}
	got2, err := GetsizeFull(tty2)
	if err != nil {
		t.Fatalf("GetsizeFull 2: %v", err)
	}
	if *got2 != *want {
		t.Fatalf("inherited size = %+v, want %+v", *got2, *want)
	}
}

func TestStartWithSize(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "printf 'pty-started-ok\n'")
	ptmx, err := StartWithSize(cmd, &Winsize{Cols: 90, Rows: 30})
	if err != nil {
		t.Fatalf("StartWithSize: %v", err)
	}
	defer ptmx.Close()

	var out bytes.Buffer
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(&out, ptmx)
	}()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("cmd.Wait: %v", err)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = ptmx.Close()
		<-done
	}
	if !strings.Contains(out.String(), "pty-started-ok") {
		t.Fatalf("output = %q, want pty-started-ok", out.String())
	}
}

func TestStartWithSizeCustomStdinAndAllStdio(t *testing.T) {
	t.Run("custom stdin uses stdout fd for controlling tty", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "IFS= read -r v; printf 'in=%s tty=' \"$v\"; [ -c /dev/tty ] && printf ok >/dev/tty")
		cmd.Stdin = strings.NewReader("from-pipe\n")
		ptmx, err := StartWithSize(cmd, &Winsize{Cols: 80, Rows: 24})
		if err != nil {
			t.Fatalf("StartWithSize with custom stdin: %v", err)
		}
		defer ptmx.Close()

		var out bytes.Buffer
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = io.Copy(&out, ptmx)
		}()
		if err := cmd.Wait(); err != nil {
			t.Fatalf("cmd.Wait: %v", err)
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = ptmx.Close()
			<-done
		}
		if !strings.Contains(out.String(), "in=from-pipe tty=ok") {
			t.Fatalf("output = %q, want in=from-pipe tty=ok", out.String())
		}
	})

	t.Run("all stdio overridden uses ExtraFiles fd for controlling tty", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var stdout, stderr bytes.Buffer
		cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "IFS= read -r v; printf 'out=%s' \"$v\"; printf 'via-ctty\n' >/dev/tty")
		cmd.Stdin = strings.NewReader("piped\n")
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		ptmx, err := StartWithSize(cmd, &Winsize{Cols: 80, Rows: 24})
		if err != nil {
			t.Fatalf("StartWithSize with all stdio set: %v", err)
		}
		defer ptmx.Close()

		var ptyOut bytes.Buffer
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = io.Copy(&ptyOut, ptmx)
		}()
		if err := cmd.Wait(); err != nil {
			t.Fatalf("cmd.Wait: %v (stderr=%q)", err, stderr.String())
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = ptmx.Close()
			<-done
		}
		if stdout.String() != "out=piped" {
			t.Fatalf("stdout = %q, want out=piped", stdout.String())
		}
		if !strings.Contains(ptyOut.String(), "via-ctty") {
			t.Fatalf("pty output = %q, want via-ctty", ptyOut.String())
		}
	})
}

func TestStartWithSizeUnderStackShrink(t *testing.T) {
	trueBin, err := exec.LookPath("true")
	if err != nil {
		t.Skipf("true not found: %v", err)
	}
	var stop atomic.Bool
	gcDone := make(chan struct{})
	go func() {
		defer close(gcDone)
		for !stop.Load() {
			runtime.GC()
		}
	}()
	defer func() {
		stop.Store(true)
		<-gcDone
	}()

	const iters = 300
	for i := range iters {
		done := make(chan error, 1)
		go func() {
			_ = growStack(20)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, trueBin)
			ptmx, err := StartWithSize(cmd, &Winsize{Cols: 80, Rows: 24})
			if err != nil {
				done <- err
				return
			}
			werr := cmd.Wait()
			_ = ptmx.Close()
			done <- werr
		}()
		if err := <-done; err != nil {
			t.Fatalf("iter %d: StartWithSize under stack shrink failed: %v", i, err)
		}
	}
}
