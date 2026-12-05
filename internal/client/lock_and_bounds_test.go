package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestConvPullLockIsScopedCancellableAndAppliedOnForce(t *testing.T) {
	t.Parallel()

	t.Run("state-dir-scoped-and-cancellable", func(t *testing.T) {
		st := NewStore(Roots{StateDir: t.TempDir()})
		ctx := WithStore(context.Background(), st)
		home := t.TempDir()

		unlockA, err := lockConvPullTarget(ctx, home, "target-a")
		if err != nil {
			t.Fatalf("lock target-a: %v", err)
		}
		defer unlockA()

		// Unrelated target must not block while target-a is locked.
		unlockB, err := lockConvPullTarget(ctx, home, "target-b")
		if err != nil {
			t.Fatalf("lock target-b while target-a held: %v", err)
		}
		unlockB()

		// Cancelled context waiting on target-a must stop promptly.
		cctx, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
		defer cancel()
		start := time.Now()
		if _, err := lockConvPullTarget(cctx, home, "target-a"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("lock target-a with short deadline err = %v, want context.DeadlineExceeded", err)
		}
		if time.Since(start) > time.Second {
			t.Fatalf("lockConvPullTarget hung for %v", time.Since(start))
		}
	})

	t.Run("empty-state-dir-fallback-scoped-and-cancellable", func(t *testing.T) {
		st := NewStore(Roots{})
		ctx := WithStore(context.Background(), st)
		home := t.TempDir()

		unlockA, err := lockConvPullTarget(ctx, home, "target-a")
		if err != nil {
			t.Fatalf("fallback lock target-a: %v", err)
		}
		defer unlockA()

		unlockB, err := lockConvPullTarget(ctx, home, "target-b")
		if err != nil {
			t.Fatalf("fallback lock target-b while target-a held: %v", err)
		}
		unlockB()

		cctx, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
		defer cancel()
		if _, err := lockConvPullTarget(cctx, home, "target-a"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("fallback lock target-a err = %v, want context.DeadlineExceeded", err)
		}
	})

	t.Run("force-commit-acquires-target-lock", func(t *testing.T) {
		st := NewStore(Roots{StateDir: t.TempDir()})
		ctx := WithStore(context.Background(), st)
		home := t.TempDir()
		rootDir := filepath.Join(home, "conv")
		if err := os.MkdirAll(rootDir, 0o700); err != nil {
			t.Fatal(err)
		}
		root, err := os.OpenRoot(rootDir)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()

		unlock, err := lockConvPullTarget(ctx, home, "conv")
		if err != nil {
			t.Fatalf("lock conv: %v", err)
		}
		defer unlock()

		cctx, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
		defer cancel()
		items := []stagedConvFile{{stagedFile: stagedFile{tmpRel: "tmp", destRel: "dest"}}}
		_, _, _, _, err = commitStagedConversations(cctx, root, home, "conv", items, nil, true)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("forced commitStagedConversations while locked err = %v, want context.DeadlineExceeded", err)
		}
	})
}

func TestWriteWrapperDoesNotSerializeAcrossUnrelatedStores(t *testing.T) {
	t.Parallel()
	stA := NewStore(Roots{ConfigDir: t.TempDir(), CacheDir: t.TempDir(), StateDir: t.TempDir(), HomeDir: t.TempDir()})
	stB := NewStore(Roots{ConfigDir: t.TempDir(), CacheDir: t.TempDir(), StateDir: t.TempDir(), HomeDir: t.TempDir()})

	sshDirA := filepath.Join(stA.ConfigDir(), "ssh")
	if err := os.MkdirAll(sshDirA, 0o700); err != nil {
		t.Fatal(err)
	}
	unlockA, err := lockPath(filepath.Join(sshDirA, ".config-box.lock"), time.Second, true)
	if err != nil {
		t.Fatalf("lock store A config: %v", err)
	}
	defer unlockA()

	// Store B must write its wrapper immediately without blocking on Store A's file lock.
	if _, err := stB.writeWrapper(Host{Name: "box", SSH: "me@example.invalid"}); err != nil {
		t.Fatalf("stB.writeWrapper while stA locked: %v", err)
	}
}

func TestIsRemoteConvUpdatedRejectsSymlinkAndNonRegular(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "real.jsonl")
	if err := os.WriteFile(target, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "link.jsonl")
	if err := os.Symlink("real.jsonl", linkPath); err != nil {
		t.Fatal(err)
	}
	subDir := filepath.Join(dir, "subdir.jsonl")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	// Link length of "real.jsonl" is 10; size match must still return true without opening sc (nil).
	if !isRemoteConvUpdated(nil, root, remoteConvFile{destRel: "link.jsonl", size: 10}) {
		t.Fatal("isRemoteConvUpdated returned false for symlink")
	}
	if !isRemoteConvUpdated(nil, root, remoteConvFile{destRel: "subdir.jsonl", size: 0}) {
		t.Fatal("isRemoteConvUpdated returned false for directory")
	}
}

func TestSessionCacheConcurrentUpdatesPreserveAllChanges(t *testing.T) {
	t.Parallel()
	st := NewStore(Roots{StateDir: t.TempDir()})
	const n = 20
	initial := make([]Session, n)
	for i := range n {
		initial[i] = Session{ID: fmt.Sprintf("fgt0%04d", i), Name: fmt.Sprintf("old-%d", i), Agent: "claude"}
	}
	st.RememberLists(map[string]HostList{
		"h-forget": {Sessions: initial, At: time.Now()},
	})

	var wg sync.WaitGroup
	for i := range n {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			st.RememberSession("h-add", Session{ID: fmt.Sprintf("add0%04d", idx), Name: fmt.Sprintf("new-%d", idx), Agent: "claude"})
		}(i)
		go func(idx int) {
			defer wg.Done()
			st.ForgetSession("h-forget", fmt.Sprintf("fgt0%04d", idx))
		}(i)
	}
	wg.Wait()

	cache := st.LoadSessionCache()
	if got := len(cache.Sessions["h-add"]); got != n {
		t.Fatalf("h-add sessions = %d, want %d (concurrent updates lost)", got, n)
	}
	if got := len(cache.Sessions["h-forget"]); got != 0 {
		t.Fatalf("h-forget sessions = %d, want 0 (deleted sessions resurrected)", got)
	}
}

func TestBoundedRegularReadsRejectOversizedPinAndOwnerFiles(t *testing.T) {
	t.Parallel()
	st := NewStore(Roots{ConfigDir: t.TempDir(), StateDir: t.TempDir(), HomeDir: t.TempDir()})

	// Oversized pin file must fail closed with host_key_unreadable.
	pinPath, err := st.PinPath("bigpin")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(pinPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pinPath, make([]byte, maxPinFileBytes+10), 0o600); err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = writePinFileLocked(WithStore(context.Background(), st), "bigpin", []ssh.PublicKey{sshPub}, "", false)
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "host_key_unreadable" || ue.Kind != KindRefused {
		t.Fatalf("oversized pin err = %v, want host_key_unreadable/KindRefused", err)
	}

	// Oversized session-machine owner file returns empty string cleanly.
	ownerPath := st.SessionMachineOwnerPath("bigowner")
	if err := os.MkdirAll(filepath.Dir(ownerPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ownerPath, make([]byte, maxSessionMachineOwnerBytes+10), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := st.LoadSessionMachineOwner("bigowner"); got != "" {
		t.Fatalf("LoadSessionMachineOwner(oversized) = %q, want empty", got)
	}

	// Round-trip normal owner file through writePrivateAtomic.
	if err := st.SaveSessionMachineOwner("okowner", "abcd2345"); err != nil {
		t.Fatalf("SaveSessionMachineOwner: %v", err)
	}
	if got := st.LoadSessionMachineOwner("okowner"); got != "abcd2345" {
		t.Fatalf("LoadSessionMachineOwner = %q, want abcd2345", got)
	}

	// Non-regular ~/.ssh/config (directory) returns nil without blocking.
	if runtime.GOOS != "windows" {
		sshDir := filepath.Join(st.HomeDir(), ".ssh")
		if err := os.MkdirAll(filepath.Join(sshDir, "config"), 0o700); err != nil {
			t.Fatal(err)
		}
		if hosts := st.SSHConfigHosts(); len(hosts) != 0 {
			t.Fatalf("SSHConfigHosts on directory config = %v, want empty", hosts)
		}
	}
}
