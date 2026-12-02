package api

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestExecRecordRoundTrip(t *testing.T) {
	var wire bytes.Buffer
	big := bytes.Repeat([]byte("a"), execChunkSize+123)
	if err := WriteExecChunk(&wire, ExecRecordStdout, big); err != nil {
		t.Fatal(err)
	}
	if err := WriteExecChunk(&wire, ExecRecordStderr, []byte("err line\n")); err != nil {
		t.Fatal(err)
	}
	if err := WriteExecExit(&wire, 42); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	code, err := ReadExecStream(&wire, &out, &errOut)
	if err != nil {
		t.Fatal(err)
	}
	if code != 42 {
		t.Fatalf("code = %d, want 42", code)
	}
	if !bytes.Equal(out.Bytes(), big) {
		t.Fatalf("stdout len = %d, want %d", out.Len(), len(big))
	}
	if errOut.String() != "err line\n" {
		t.Fatalf("stderr = %q", errOut.String())
	}
}

func TestReadExecStreamRejectsOutOfRangeExitCode(t *testing.T) {
	for _, rawCode := range []uint32{256, 1000, 0xffffffff} {
		var rec [5]byte
		rec[0] = ExecRecordExit
		binary.LittleEndian.PutUint32(rec[1:], rawCode)
		code, err := ReadExecStream(bytes.NewReader(rec[:]), nil, nil)
		if err == nil || code != 125 {
			t.Errorf("ReadExecStream(exit=%d) = (%d, %v), want (125, error)", rawCode, code, err)
		}
	}
	// Boundary 255 must still succeed.
	var okRec [5]byte
	okRec[0] = ExecRecordExit
	binary.LittleEndian.PutUint32(okRec[1:], 255)
	code, err := ReadExecStream(bytes.NewReader(okRec[:]), nil, nil)
	if err != nil || code != 255 {
		t.Errorf("ReadExecStream(exit=255) = (%d, %v), want (255, nil)", code, err)
	}
}
