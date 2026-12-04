//go:build linux

package main

import (
	"os"
	"testing"
)

func TestOSRuntimeOpsDirFSyncReturnsErrorOnClosedRoot(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	_ = root.Close()
	if err := (osRuntimeOps{}).DirFSync(root); err == nil {
		t.Fatal("osRuntimeOps.DirFSync(closed root) returned nil, want error")
	}
}
