package cli

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
)

// ProxyCommand runs this very client: the name on PATH only when it is this
// executable, and this executable's path when PATH holds another copy.
func TestProxyBinaryIsTheRunningClient(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skip("no executable path")
	}
	old := lookPath
	t.Cleanup(func() { lookPath = old })

	link := filepath.Join(t.TempDir(), brand.Name)
	if err := os.Symlink(exe, link); err != nil {
		t.Fatal(err)
	}
	lookPath = func(string) (string, error) { return link, nil }
	if got := proxyBinary(); got != brand.Name {
		t.Errorf("PATH holds a link to this client: got %q, want %q", got, brand.Name)
	}

	other := filepath.Join(t.TempDir(), brand.Name)
	if err := os.WriteFile(other, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	lookPath = func(string) (string, error) { return other, nil }
	if got := proxyBinary(); got != shellWord(exe) {
		t.Errorf("PATH holds another copy: got %q, want this client's path %q", got, shellWord(exe))
	}

	lookPath = func(string) (string, error) { return "", errors.New("not found") }
	if got := proxyBinary(); got != shellWord(exe) {
		t.Errorf("nothing on PATH: got %q, want %q", got, shellWord(exe))
	}
}
