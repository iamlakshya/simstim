//go:build unix

package sdk

import (
	"bytes"
	"io"
	"os"
	"testing"
	"time"
)

func TestStderrRelayJoinsFullUnreadOSPipeWithoutCloseStderr(t *testing.T) {
	t.Parallel()
	childR, childW, err := os.Pipe()
	if err != nil {
		t.Fatalf("child os.Pipe: %v", err)
	}
	dstR, dstW, err := os.Pipe()
	if err != nil {
		_ = childR.Close()
		_ = childW.Close()
		t.Fatalf("dst os.Pipe: %v", err)
	}
	defer dstR.Close()
	defer dstW.Close()

	relay := startStderrRelay(childR, maxStderrTailBytes, dstW, nil)
	// Write enough stderr to fill the OS pipe buffer completely and queue
	// extra chunks in mirrorCh so mirrorLoop blocks inside Write.
	payload := bytes.Repeat([]byte("e"), 256<<10)
	if _, err := childW.Write(payload); err != nil {
		_ = childW.Close()
		t.Fatalf("write child stderr: %v", err)
	}
	if err := childW.Close(); err != nil {
		t.Fatalf("close child stderr: %v", err)
	}
	<-relay.drainDone

	relay.finish(30 * time.Millisecond)

	select {
	case <-relay.mirrorDone:
	default:
		t.Fatal("finish returned with mirrorLoop still blocked on full unread os.Pipe")
	}
	if queued := len(relay.mirrorCh); queued != 0 {
		t.Fatalf("mirrorCh retained %d queued buffer(s) after finish, want 0", queued)
	}

	// Drain buffered stderr concurrently while writing a marker on the caller's
	// original dstW to prove dstW was neither closed nor deadline-poisoned.
	const marker = "\ncaller-pipe-still-usable\n"
	writeErr := make(chan error, 1)
	go func() {
		_, werr := io.WriteString(dstW, marker)
		writeErr <- werr
	}()
	var got bytes.Buffer
	buf := make([]byte, 32<<10)
	for !bytes.HasSuffix(got.Bytes(), []byte(marker)) {
		n, rerr := dstR.Read(buf)
		if n > 0 {
			got.Write(buf[:n])
		}
		if rerr != nil {
			t.Fatalf("read caller os.Pipe: %v", rerr)
		}
	}
	if werr := <-writeErr; werr != nil {
		t.Fatalf("caller os.Pipe writer unusable after finish: %v", werr)
	}
}
