//go:build windows

package cli

import (
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/term"
)

func ignoreSIGPIPE() func() { return func() {} }

// openTTYControl opens CONOUT$ for --json diagnostic commands before
// term.MakeRaw runs, so redirected stdout and stderr still work on Windows.
var openTTYControl = openWindowsTTYControl

func openWindowsTTYControl(in *os.File) (io.Writer, func(), error) {
	if in == nil || !term.IsTerminal(int(in.Fd())) {
		return nil, nil, errors.New("stdin is not a terminal")
	}
	con, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open console output: %w", err)
	}
	if !term.IsTerminal(int(con.Fd())) {
		_ = con.Close()
		return nil, nil, errors.New("console output is not a terminal")
	}
	return con, func() { _ = con.Close() }, nil
}
