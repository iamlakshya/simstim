//go:build !unix

package alerts

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"time"
)

// openNonBlock opens path read-only.
func openNonBlock(path string) (*os.File, error) { return os.Open(path) }

// checkPrivateInfo checks that st is a regular file where files have no Unix
// modes. Hosts are Linux; this file only lets the package build everywhere.
func checkPrivateInfo(path string, st fs.FileInfo) error {
	if !st.Mode().IsRegular() {
		return &Error{Msg: path + " is not a regular file, so it is not used", Hint: "Use a regular file."}
	}
	return nil
}

// ownGroup gives a command a short time to finish its output after a timeout.
func ownGroup(cmd *exec.Cmd) { cmd.WaitDelay = 2 * time.Second }

// killGroup is a no-op where commands do not run in Unix process groups.
func killGroup(*exec.Cmd) error { return nil }

// shell is the program that runs a command destination.
const shell = "sh"

// withLock runs fn with path open. There is no lock: only Linux hosts run
// holders.
func withLock(_ context.Context, path string, fn func(f *os.File) error) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	return fn(f)
}
