package client

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/iamlakshya/simstim/internal/proto"
)

func TestRemoteExecStreamWaitReportsReadAndDecodeErrors(t *testing.T) {
	t.Parallel()

	t.Run("premature-eof", func(t *testing.T) {
		var buf bytes.Buffer
		w := proto.NewWriter(&buf)
		_ = w.Write(proto.TOutput, append([]byte{1}, []byte("hello")...))
		// Stream ends without TEnded.
		es := newRemoteExecStream(bufio.NewReader(&buf), proto.NewWriter(io.Discard), nil, nil)
		out, _ := io.ReadAll(es.Stdout())
		if string(out) != "hello" {
			t.Fatalf("stdout = %q, want hello", out)
		}
		code, err := es.Wait()
		if !errors.Is(err, io.ErrUnexpectedEOF) || code != 1 {
			t.Fatalf("Wait() = (%d, %v), want (1, ErrUnexpectedEOF)", code, err)
		}
	})

	t.Run("malformed-ended-json", func(t *testing.T) {
		var buf bytes.Buffer
		w := proto.NewWriter(&buf)
		_ = w.Write(proto.TEnded, []byte("{bad-json"))
		es := newRemoteExecStream(bufio.NewReader(&buf), proto.NewWriter(io.Discard), nil, nil)
		_, _ = io.ReadAll(es.Stdout())
		code, err := es.Wait()
		if err == nil || code != 1 {
			t.Fatalf("Wait() = (%d, %v), want non-nil decode error and code 1", code, err)
		}
	})

	t.Run("corrupt-frame", func(t *testing.T) {
		// Frame header of length 0 is invalid.
		var raw [4]byte
		binary.LittleEndian.PutUint32(raw[:], 0)
		es := newRemoteExecStream(bufio.NewReader(bytes.NewReader(raw[:])), proto.NewWriter(io.Discard), nil, nil)
		_, _ = io.ReadAll(es.Stdout())
		code, err := es.Wait()
		if err == nil || code != 1 {
			t.Fatalf("Wait() = (%d, %v), want non-nil read error and code 1", code, err)
		}
	})

	t.Run("valid-ended", func(t *testing.T) {
		var buf bytes.Buffer
		w := proto.NewWriter(&buf)
		_ = w.WriteJSON(proto.TEnded, proto.Ended{ExitCode: 42})
		es := newRemoteExecStream(bufio.NewReader(&buf), proto.NewWriter(io.Discard), nil, nil)
		_, _ = io.ReadAll(es.Stdout())
		code, err := es.Wait()
		if err != nil || code != 42 {
			t.Fatalf("Wait() = (%d, %v), want (42, nil)", code, err)
		}
	})
}
