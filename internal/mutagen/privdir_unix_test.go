//go:build unix

package mutagen

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/client"
)

func TestEnsurePrivateDirRejectsUnsafeTempDirFallbackAndSSHBin(t *testing.T) {
	// Force DataDir to fall back to os.TempDir() by unsetting XDG_RUNTIME_DIR
	// and using a stateDir longer than maxDaemonSockBytes.
	tmpRoot := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("TMPDIR", tmpRoot)

	longState := filepath.Join(tmpRoot, strings.Repeat("s", 100))
	dataDir := DataDir(longState)
	if !strings.HasPrefix(dataDir, tmpRoot+string(os.PathSeparator)) {
		t.Fatalf("DataDir(%q) = %q, want fallback under %q", longState, dataDir, tmpRoot)
	}

	mockBin := filepath.Join(tmpRoot, "mock-mutagen")
	if err := os.WriteFile(mockBin, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	laptopDir := filepath.Join(tmpRoot, "work")
	if err := os.MkdirAll(laptopDir, 0o700); err != nil {
		t.Fatal(err)
	}
	startOpt := StartOptions{
		StateDir:        longState,
		HostName:        "box",
		SessionID:       "priv1234",
		LaptopDir:       laptopDir,
		RemoteWorkspace: "/work/app",
		RemoteHome:      "/home/agent",
		BinOverride:     mockBin,
		SkipSSHSetup:    true,
	}

	// 1. Pre-created symlink at fallback dataDir must be refused by Start and WriteSSHWrappers.
	targetDir := filepath.Join(tmpRoot, "evil-target")
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetDir, dataDir); err != nil {
		t.Fatal(err)
	}
	var ue *client.UserError
	if _, err := Start(context.Background(), startOpt); !errors.As(err, &ue) || ue.Code != "sync_failed" {
		t.Fatalf("Start with symlink dataDir = %v, want sync_failed UserError", err)
	}
	if _, err := WriteSSHWrappers(dataDir, "/bin/true", "/tmp/cfg", HomesPath(dataDir)); err == nil {
		t.Fatal("WriteSSHWrappers with symlink dataDir succeeded, want error")
	}
	_ = os.Remove(dataDir)

	// 2. World-writable (0777) pre-created dataDir must be refused.
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dataDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := Start(context.Background(), startOpt); !errors.As(err, &ue) || ue.Code != "sync_failed" {
		t.Fatalf("Start with 0777 dataDir = %v, want sync_failed UserError", err)
	}
	if _, err := WriteSSHWrappers(dataDir, "/bin/true", "/tmp/cfg", HomesPath(dataDir)); err == nil {
		t.Fatal("WriteSSHWrappers with 0777 dataDir succeeded, want error")
	}

	// 3. Valid 0700 dataDir with 0777 or symlink sshbin must be refused by WriteSSHWrappers.
	if err := os.Chmod(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sshBin := filepath.Join(dataDir, "sshbin")
	if err := os.MkdirAll(sshBin, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sshBin, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteSSHWrappers(dataDir, "/bin/true", "/tmp/cfg", HomesPath(dataDir)); err == nil {
		t.Fatal("WriteSSHWrappers with 0777 sshbin succeeded, want error")
	}
	_ = os.Remove(sshBin)
	if err := os.Symlink(targetDir, sshBin); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteSSHWrappers(dataDir, "/bin/true", "/tmp/cfg", HomesPath(dataDir)); err == nil {
		t.Fatal("WriteSSHWrappers with symlink sshbin succeeded, want error")
	}
	_ = os.Remove(sshBin)

	// 4. Foreign-owned dataDir must be refused.
	origOwner := ownerOf
	ownerOf = func(os.FileInfo) int { return os.Getuid() + 1 }
	t.Cleanup(func() { ownerOf = origOwner })
	if _, err := Start(context.Background(), startOpt); !errors.As(err, &ue) || ue.Code != "sync_failed" {
		t.Fatalf("Start with foreign-owned dataDir = %v, want sync_failed UserError", err)
	}
	ownerOf = origOwner

	// 5. Clean private dataDir and sshbin succeed with mode 0700.
	if _, err := WriteSSHWrappers(dataDir, "/bin/true", "/tmp/cfg", HomesPath(dataDir)); err != nil {
		t.Fatalf("WriteSSHWrappers on clean 0700 dataDir: %v", err)
	}
	fi, err := os.Lstat(sshBin)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("sshbin stat = (%v, %v), want 0700 dir", fi, err)
	}
}
