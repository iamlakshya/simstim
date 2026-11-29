//go:build unix

package sandbox

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestReadRepoFileRefusesFIFOWithoutBlocking(t *testing.T) {
	repo := t.TempDir()
	p := filepath.Join(repo, RepoFileRel())
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	_, err := ReadRepoFile(repo, repo)
	var rfe *RepoFileError
	if !errors.As(err, &rfe) {
		t.Fatalf("FIFO err = %v, want *RepoFileError", err)
	}
}
