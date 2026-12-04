//go:build unix

package client

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/proto"
)

func TestRunExecStreamStopsAndJoinsNonPollableBlockingPipeStdin(t *testing.T) {
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		t.Fatalf("unix.Pipe: %v", err)
	}
	// os.NewFile on a blocking pipe fd is NOT registered with Go's netpoller,
	// so SetReadDeadline returns os.ErrNoDeadline (just like inherited os.Stdin).
	pr := os.NewFile(uintptr(fds[0]), "blocking-stdin-r")
	pw := os.NewFile(uintptr(fds[1]), "blocking-stdin-w")
	defer pr.Close()
	defer pw.Close()

	if err := pr.SetReadDeadline(time.Time{}); err == nil {
		t.Fatal("expected blocking pipe fd to return os.ErrNoDeadline")
	}

	s2cR, s2cW := io.Pipe()
	c2sR, c2sW := io.Pipe()
	defer s2cR.Close()
	defer c2sR.Close()
	go func() { _, _ = io.Copy(io.Discard, c2sR) }()

	es := newRemoteExecStream(bufio.NewReader(s2cR), proto.NewWriter(c2sW), func() {
		_ = s2cW.Close()
		_ = c2sW.Close()
	}, nil)
	go func() {
		b, _ := json.Marshal(proto.Ended{ExitCode: 0})
		_ = proto.NewWriter(s2cW).Write(proto.TEnded, b)
	}()

	start := time.Now()
	code, err := runExecStream(context.Background(), es, pr, io.Discard, io.Discard)
	if code != 0 || err != nil {
		t.Fatalf("runExecStream = (%d, %v), want (0, nil)", code, err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("runExecStream took %s to stop non-pollable stdin", elapsed)
	}

	// Bytes written afterwards must arrive intact on pr without being stolen.
	want := "after-exec-bytes\n"
	if _, err := io.WriteString(pw, want); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(want))
	if _, err := io.ReadFull(pr, buf); err != nil {
		t.Fatalf("read after runExecStream failed: %v", err)
	}
	if string(buf) != want {
		t.Fatalf("subsequent read = %q, want %q", buf, want)
	}
}

func TestReadSecretFromReaderCancelsNonPollableBlockingPipeWithoutClosing(t *testing.T) {
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		t.Fatalf("unix.Pipe: %v", err)
	}
	pr := os.NewFile(uintptr(fds[0]), "blocking-secret-r")
	pw := os.NewFile(uintptr(fds[1]), "blocking-secret-w")
	defer pr.Close()
	defer pw.Close()

	if err := pr.SetReadDeadline(time.Time{}); err == nil {
		t.Fatal("expected blocking pipe fd to return os.ErrNoDeadline")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := ReadSecretFromReaderContext(ctx, pr, "GOOD_NAME")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ReadSecretFromReaderContext(blocking pipe timeout) = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("ReadSecretFromReaderContext took %s to cancel blocking pipe", elapsed)
	}

	// Caller's blocking fd must remain open and readable with no leaked reader.
	if _, err := io.WriteString(pw, "fresh-secret\n"); err != nil {
		t.Fatalf("write after cancel: %v", err)
	}
	_ = pw.Close()
	got, err := ReadSecretFromReaderContext(context.Background(), pr, "GOOD_NAME")
	if err != nil || string(got) != "fresh-secret" {
		t.Fatalf("subsequent read after cancel = (%q, %v), want fresh-secret", string(got), err)
	}
}
