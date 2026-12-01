package tui

import (
	"bytes"
	"context"
	"os"
	"testing"
)

func TestRunPendingExecNilGuard(t *testing.T) {
	m := &Model{}
	got, err := m.runPendingExec(context.Background(), nil, nil, false)
	if got != nil || err != nil {
		t.Fatalf("runPendingExec(nil) = (%v, %v), want (nil, nil)", got, err)
	}
}

func TestFuncExecWiresStderr(t *testing.T) {
	var errBuf bytes.Buffer
	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = devNull.Close() }()

	var gotDefault, gotCustom any
	var x *funcExec
	x = &funcExec{run: func(_, out *os.File) error {
		gotDefault = x.stderr(out)
		return nil
	}}
	x.SetStdout(devNull)
	if err := x.Run(); err != nil {
		t.Fatal(err)
	}
	if gotDefault != devNull {
		t.Fatalf("default stderr = %T, want injected stdout", gotDefault)
	}

	x.SetStderr(&errBuf)
	x.run = func(_, out *os.File) error {
		gotCustom = x.stderr(out)
		return nil
	}
	if err := x.Run(); err != nil {
		t.Fatal(err)
	}
	if gotCustom != &errBuf {
		t.Fatalf("custom stderr = %T, want injected errBuf", gotCustom)
	}
}
