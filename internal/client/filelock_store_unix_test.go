//go:build unix

package client

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/diag"
)

func TestLocalReadersRejectFIFOWithoutBlocking(t *testing.T) {
	dir := t.TempDir()

	// 1. folder-sessions.json FIFO
	fsFIFO := filepath.Join(dir, "folder-sessions.json")
	if err := unix.Mkfifo(fsFIFO, 0o600); err != nil {
		t.Fatalf("mkfifo folder-sessions: %v", err)
	}
	done := make(chan struct{}, 1)
	go func() {
		_, _ = loadFolderSessionsStrict(fsFIFO)
		done <- struct{}{}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("loadFolderSessionsStrict blocked on FIFO")
	}

	// 2. outside.txt FIFO in noteOutside
	outDir := filepath.Join(dir, "debug")
	outFIFO := filepath.Join(outDir, diag.OutsideList)
	if err := unix.Mkdir(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(outFIFO, 0o600); err != nil {
		t.Fatalf("mkfifo outside.txt: %v", err)
	}
	go func() {
		noteOutside(outDir, "/tmp/other.jsonl")
		done <- struct{}{}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("noteOutside blocked on FIFO")
	}

	// 3. facts.json FIFO
	cacheDir := filepath.Join(dir, "cache")
	if err := unix.Mkdir(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(cacheDir, "facts.json"), 0o600); err != nil {
		t.Fatalf("mkfifo facts.json: %v", err)
	}
	ctx := WithStore(context.Background(), NewStore(Roots{CacheDir: cacheDir}))
	go func() {
		_ = loadFactsCache(ctx)
		done <- struct{}{}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("loadFactsCache blocked on FIFO")
	}
}
