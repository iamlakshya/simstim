//go:build unix

package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestBoundedRegularReadsRejectFIFOWithoutBlocking(t *testing.T) {
	t.Parallel()
	st := NewStore(Roots{ConfigDir: t.TempDir(), StateDir: t.TempDir(), HomeDir: t.TempDir()})

	// FIFO at pin file path fails closed with host_key_unreadable without blocking.
	pinPath, err := st.PinPath("fifopin")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(pinPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(pinPath, 0o600); err != nil {
		t.Fatalf("mkfifo pin: %v", err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = writePinFileLocked(WithStore(context.Background(), st), "fifopin", []ssh.PublicKey{sshPub}, "", false)
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "host_key_unreadable" || ue.Kind != KindRefused {
		t.Fatalf("fifo pin err = %v, want host_key_unreadable/KindRefused", err)
	}

	// FIFO at session-machine owner path returns empty string without blocking.
	ownerPath := st.SessionMachineOwnerPath("fifoowner")
	if err := os.MkdirAll(filepath.Dir(ownerPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(ownerPath, 0o600); err != nil {
		t.Fatalf("mkfifo owner: %v", err)
	}
	if got := st.LoadSessionMachineOwner("fifoowner"); got != "" {
		t.Fatalf("LoadSessionMachineOwner(fifo) = %q, want empty", got)
	}

	// FIFO at ~/.ssh/config returns empty host list without blocking.
	sshDir := filepath.Join(st.HomeDir(), ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(sshDir, "config"), 0o600); err != nil {
		t.Fatalf("mkfifo ssh config: %v", err)
	}
	if hosts := st.SSHConfigHosts(); len(hosts) != 0 {
		t.Fatalf("SSHConfigHosts(fifo) = %v, want empty", hosts)
	}

	// FIFO inside conversation directory returns true from isRemoteConvUpdated without blocking.
	convDir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(convDir, "pipe.jsonl"), 0o600); err != nil {
		t.Fatalf("mkfifo conv: %v", err)
	}
	root, err := os.OpenRoot(convDir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if !isRemoteConvUpdated(nil, root, remoteConvFile{destRel: "pipe.jsonl", size: 0}) {
		t.Fatal("isRemoteConvUpdated returned false for FIFO")
	}
}
