//go:build unix

package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/muesli/cancelreader"

	"github.com/iamlakshya/simstim/internal/pty"
)

func TestRunTokenLoginRealTTYInputCancelsCleanly(t *testing.T) {
	tok := "sk-ant-oat01-RealTTYInputCancelTest_0123456789abcdefghijkl"
	dir := t.TempDir()
	script := filepath.Join(dir, "fake-claude")
	body := `#!/bin/sh
printf 'Opening browser...\r\n'
printf '%s\r\n' '` + tok + `'
`
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}

	// Open a real outer PTY pair and pass its slave TTY as stdin with no input
	// ever typed, verifying RunTokenLogin cancels the TTY reader and returns
	// promptly when the child exits.
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatalf("pty.Open: %v", err)
	}
	defer func() {
		_ = slave.Close()
		_ = master.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var out bytes.Buffer
	got, err := RunTokenLogin(ctx, []string{script}, "sk-ant-oat01-", slave, &out)
	if err != nil {
		t.Fatalf("RunTokenLogin with real TTY stdin: %v", err)
	}
	if string(got) != tok {
		t.Fatalf("captured = %q, want %q", string(got), tok)
	}
	if strings.Contains(out.String(), "RealTTYInputCancelTest") {
		t.Fatalf("real TTY output leaked token:\n%s", out.String())
	}
}

func TestRunTokenLoginPropagatesInputReaderError(t *testing.T) {
	oldOpen := openTokenLoginReader
	sentinel := errors.New("boom cancelreader")
	openTokenLoginReader = func(io.Reader) (cancelreader.CancelReader, error) {
		return nil, sentinel
	}
	t.Cleanup(func() { openTokenLoginReader = oldOpen })

	err := runTokenLoginPlatform(context.Background(), []string{"/bin/true"}, strings.NewReader("x"), NewTokenStreamFilter("sk-", io.Discard))
	if !errors.Is(err, sentinel) {
		t.Fatalf("runTokenLoginPlatform err = %v, want wrapping %v", err, sentinel)
	}
}
