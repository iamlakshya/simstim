package sshconfig

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestConcurrentEnsureHostKeyReturnsSingleIdentity(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	const workers = 16
	start := make(chan struct{})
	fps := make([]string, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			signer, err := EnsureHostKey(state)
			if err != nil {
				errs[idx] = err
				return
			}
			fps[idx] = ssh.FingerprintSHA256(signer.PublicKey())
		}(i)
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("worker %d EnsureHostKey: %v", i, err)
		}
	}
	disk, err := EnsureHostKey(state)
	if err != nil {
		t.Fatalf("final EnsureHostKey: %v", err)
	}
	want := ssh.FingerprintSHA256(disk.PublicKey())
	for i, fp := range fps {
		if fp != want {
			t.Fatalf("worker %d got host key %s, disk has %s", i, fp, want)
		}
	}
}

func TestEnsureHostKeyRejectsOversizedFile(t *testing.T) {
	state := t.TempDir()
	keyPath := HostKeyPath(state)
	if err := os.WriteFile(keyPath, bytes.Repeat([]byte("A"), int(maxHostKeyBytes)+1), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := EnsureHostKey(state)
	if err == nil || !strings.Contains(err.Error(), "exceeds size limit") {
		t.Fatalf("EnsureHostKey on oversized file = %v, want size limit error", err)
	}
}
