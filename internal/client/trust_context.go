package client

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

const maxCorruptBackups = 1000

var maxTrustFileBytes int64 = 4 << 20

// RememberSetupContext keeps the hash-bound answer under the accepted trust
// locks. Waiting and pre-commit persistence stop when ctx ends. A committed
// answer stays committed even when cancellation follows its rename.
func RememberSetupContext(ctx context.Context, host, repo string, run bool, hash string) (warn *UserError, err error) {
	return storeFromContext(ctx).RememberSetupContext(ctx, host, repo, run, hash)
}

type trustFileLock struct {
	mu       *sync.Mutex
	wait     time.Duration
	lockPath func(*Store) string
	stopped  func(error) error
	waitErr  func(*Store, error) error
}

// withLockedTrustStore runs fn under the store's process and file locks,
// creating StateDir if needed and stopping before fn if ctx is cancelled.
func (s *Store) withLockedTrustStore(ctx context.Context, spec trustFileLock, fn func(context.Context, *Store) (*UserError, error)) (*UserError, error) {
	if err := ctx.Err(); err != nil {
		return nil, spec.stopped(err)
	}
	st := s.orDefault()
	deadline := time.Now().Add(spec.wait)
	if err := lockProcessMutexContext(ctx, spec.mu, deadline); err != nil {
		return nil, spec.waitErr(st, err)
	}
	defer spec.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, spec.stopped(err)
	}
	if err := os.MkdirAll(st.StateDir(), 0o700); err != nil {
		return nil, fmt.Errorf("make %s: %w", st.StateDir(), err)
	}
	remaining := max(time.Until(deadline), 0)
	unlock, err := lockPathContext(ctx, spec.lockPath(st), remaining, true)
	if err != nil {
		return nil, spec.waitErr(st, err)
	}
	defer unlock()
	if err := ctx.Err(); err != nil {
		return nil, spec.stopped(err)
	}
	return fn(ctx, st)
}

// RememberSetupContext keeps the hash-bound setup-script answer under s.
func (s *Store) RememberSetupContext(ctx context.Context, host, repo string, run bool, hash string) (warn *UserError, err error) {
	return s.withLockedTrustStore(ctx, trustFileLock{
		mu:       &trustMu,
		wait:     trustWait,
		lockPath: func(st *Store) string { return st.trustPath() + ".lock" },
		stopped:  setupTrustStopped,
		waitErr:  (*Store).setupTrustWaitError,
	}, func(ctx context.Context, st *Store) (*UserError, error) {
		f, warn, stuck, err := st.loadTrustContext(ctx)
		if err != nil {
			return warn, setupTrustStopped(err)
		}
		if stuck {
			return nil, warn
		}
		return warn, st.saveAnswerContext(ctx, f, host, repo, run, hash)
	})
}

// lockProcessMutexContext acquires mu before deadline while stopping promptly
// on ctx cancellation. Shared by setup-trust and grant-trust stores.
func lockProcessMutexContext(ctx context.Context, mu *sync.Mutex, deadline time.Time) error {
	return lockProcessMutexDeadline(ctx.Done(), ctx.Err, mu, deadline)
}

func lockProcessMutexDeadline(done <-chan struct{}, checkErr func() error, mu *sync.Mutex, deadline time.Time) error {
	canceled := func() error {
		if checkErr == nil {
			return nil
		}
		return checkErr()
	}
	for {
		if err := canceled(); err != nil {
			return err
		}
		if mu.TryLock() {
			if err := canceled(); err != nil {
				mu.Unlock()
				return err
			}
			return nil
		}
		if !time.Now().Before(deadline) {
			return errLockBusy
		}
		timer := time.NewTimer(time.Millisecond)
		select {
		case <-done:
			timer.Stop()
			return canceled()
		case <-timer.C:
		}
	}
}

// rotateCorruptFileContext moves a corrupt trust store at targetPath to the
// first unused <targetPath>.bad[.N] path (up to maxCorruptBackups) while
// honouring ctx cancellation.
func rotateCorruptFileContext(ctx context.Context, targetPath string, renameFn func(string, string) error) (badPath string, moveErr error, stopped error) {
	for i := range maxCorruptBackups {
		if err := ctx.Err(); err != nil {
			return "", nil, err
		}
		bad := targetPath + ".bad"
		if i > 0 {
			bad += "." + strconv.Itoa(i)
		}
		_, err := os.Lstat(bad)
		switch {
		case err == nil:
			continue
		case !errors.Is(err, fs.ErrNotExist):
			return "", fmt.Errorf("check %s: %w", filepath.Base(bad), err), nil
		}
		if err := ctx.Err(); err != nil {
			return "", nil, err
		}
		if err := renameFn(targetPath, bad); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", err, nil
		}
		return bad, nil, nil
	}
	return "", fmt.Errorf("too many corrupt backups for %s (limit %d)", filepath.Base(targetPath), maxCorruptBackups), nil
}

// writeTrustFileContext atomically writes data to targetPath via a private
// temporary file, stopping before publication if ctx is cancelled.
func writeTrustFileContext(ctx context.Context, targetPath, tmpPattern string, data []byte, onCancel func(error) error) error {
	if err := ctx.Err(); err != nil {
		return onCancel(err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(targetPath), tmpPattern)
	if err != nil {
		return fmt.Errorf("create temp file for %s: %w", filepath.Base(targetPath), err)
	}
	committed := false
	defer func() {
		_ = tmp.Close()
		if !committed {
			_ = os.Remove(tmp.Name())
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("chmod %s: %w", tmp.Name(), err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write %s: %w", tmp.Name(), err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", tmp.Name(), err)
	}
	if err := ctx.Err(); err != nil {
		return onCancel(err)
	}
	if err := os.Rename(tmp.Name(), targetPath); err != nil {
		return fmt.Errorf("save %s: %w", filepath.Base(targetPath), err)
	}
	committed = true
	return nil
}

func (s *Store) setupTrustWaitError(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return setupTrustStopped(err)
	}
	return s.trustLockError("the answer is not kept", err)
}

func setupTrustStopped(err error) error {
	ue := &UserError{Msg: "cancelled before the setup answer was kept", Hint: "Run the command again.", Code: "cancelled", Kind: KindCancelled}
	if errors.Is(err, context.DeadlineExceeded) {
		ue = &UserError{Msg: "timed out before the setup answer was kept", Hint: "Run the command again.", Code: "timeout"}
	}
	return &StoppedError{UserError: ue, Err: err}
}
