//go:build unix

package egress

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestOAuthRefreshCancelsWhileWaitingForFileLock(t *testing.T) {
	tmpDir := t.TempDir()
	lockPath := filepath.Join(tmpDir, "chatgpt.lock")
	holder, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(holder.Fd()), unix.LOCK_EX); err != nil {
		_ = holder.Close()
		t.Fatalf("holder flock: %v", err)
	}
	t.Cleanup(func() {
		_ = unix.Flock(int(holder.Fd()), unix.LOCK_UN)
		_ = holder.Close()
	})

	eng, err := NewEngine(Config{
		Session: "devbox/lock-cancel",
		Agent:   "codex",
		Sandbox: SandboxConfig{Preset: PresetLocked},
	})
	if err != nil {
		t.Fatal(err)
	}
	ap, err := NewAddressPolicyWithHosts(nil)
	if err != nil {
		t.Fatal(err)
	}
	secrets := NewSecretStore()
	defer secrets.Close()
	if err := secrets.Arm([]BoundCredential{{
		Route:  "chatgpt",
		Name:   "CODEX_AUTH_JSON",
		Header: "Authorization",
		Format: "Bearer {value}",
		Value:  api.Secret("expired-tok"),
		OAuth: &OAuthConfig{
			Format:       AuthFormatCodexChatGPT,
			TokenURL:     "https://auth.openai.com/oauth/token",
			ClientID:     "app_EMoamEEZ73f0CkXaXp7hrann",
			RefreshToken: "rt_1",
			ExpiresAt:    time.Now().Add(-time.Minute).Unix(),
			LockFile:     lockPath,
		},
	}}); err != nil {
		t.Fatal(err)
	}

	gw, err := NewGateway(GatewayOptions{
		Engine:  eng,
		Dialer:  NewSafeDialer(ap, eng),
		Secrets: secrets,
		Routes:  DefaultGatewayRoutes("codex"),
	})
	if err != nil {
		t.Fatal(err)
	}
	route := gw.routes["chatgpt"]

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, rerr := gw.refreshOAuthRoute(ctx, route, "expired-tok", "proactive_expiry")
		done <- rerr
	}()

	select {
	case rerr := <-done:
		if !errors.Is(rerr, context.DeadlineExceeded) {
			t.Fatalf("refreshOAuthRoute err = %v, want context.DeadlineExceeded", rerr)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("refreshOAuthRoute blocked indefinitely on held flock after context deadline")
	}
}

func TestWithAuthFileLockCancelAndAcquireAfterRelease(t *testing.T) {
	tmpDir := t.TempDir()
	lockPath := filepath.Join(tmpDir, "oauth.lock")
	holder, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(holder.Fd()), unix.LOCK_EX); err != nil {
		_ = holder.Close()
		t.Fatalf("holder flock: %v", err)
	}
	var unlockOnce sync.Once
	unlock := func() {
		unlockOnce.Do(func() {
			_ = unix.Flock(int(holder.Fd()), unix.LOCK_UN)
			_ = holder.Close()
		})
	}
	t.Cleanup(unlock)

	// 1. Explicit context cancellation interrupts waiting on held flock.
	cancelCtx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(60 * time.Millisecond)
		cancel()
	}()
	called := false
	err = withAuthFileLock(cancelCtx, lockPath, func() error {
		called = true
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("withAuthFileLock cancel err = %v, want context.Canceled", err)
	}
	if called {
		t.Fatal("fn ran despite lock acquisition cancellation")
	}

	// 2. Once the holder releases the lock, a waiting caller acquires it and runs fn.
	go func() {
		time.Sleep(80 * time.Millisecond)
		unlock()
	}()
	acquireCtx, acquireCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer acquireCancel()
	if err := withAuthFileLock(acquireCtx, lockPath, func() error {
		called = true
		return nil
	}); err != nil {
		t.Fatalf("withAuthFileLock after unlock: %v", err)
	}
	if !called {
		t.Fatal("fn did not run after lock was released")
	}
}
