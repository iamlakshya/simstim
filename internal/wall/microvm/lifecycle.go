package microvm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/iamlakshya/simstim/internal/wall"
)

// CheckSocketRunning checks whether a VMM listening on apiSocket is still
// running. It returns (false, nil) only when apiSocket is confirmed absent
// (os.ErrNotExist) or probe fails with an error for which isGone reports
// confirmed VMM disappearance; all other stat, exec, HTTP or decode errors
// are returned explicitly with running=true.
func CheckSocketRunning(
	ctx context.Context,
	apiSocket string,
	probe func(context.Context) error,
	isGone func(error) bool,
) (bool, error) {
	if err := ctx.Err(); err != nil {
		return true, err
	}
	if _, err := os.Stat(apiSocket); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return true, fmt.Errorf("stat VMM socket %s: %w", apiSocket, err)
	}
	tctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	err := probe(tctx)
	if err == nil {
		return true, nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return true, ctxErr
	}
	if tctx.Err() != nil {
		return true, nil
	}
	if isGone != nil && isGone(err) {
		return false, nil
	}
	return true, err
}

// WaitSocketGone polls check every 100 ms until the VMM is confirmed gone
// (returning a zero wall.Exit) or check returns an error (preserving it in
// wall.Exit.Err).
func WaitSocketGone(check func(context.Context) (bool, error)) wall.Exit {
	ctx := context.Background()
	for {
		running, err := check(ctx)
		if err != nil {
			return wall.Exit{Code: 1, Err: err}
		}
		if !running {
			return wall.Exit{}
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// UnixSocketDialGone reports whether err from an HTTP/Unix-socket API query
// confirms the listening VMM has gone away rather than failing with a
// permission, HTTP status or JSON decode error.
func UnixSocketDialGone(apiSocket string, err error) bool {
	if errors.Is(err, os.ErrNotExist) || isConnRefusedErr(err) {
		return true
	}
	if isConnResetErr(err) || errors.Is(err, io.EOF) {
		return ProbeUnixSocketGone(apiSocket)
	}
	return false
}

// ProbeUnixSocketGone checks directly whether apiSocket has disappeared or
// refuses Unix connections, distinguishing a dead VMM from a broken CLI helper
// or live VMM returning an error.
func ProbeUnixSocketGone(apiSocket string) bool {
	if _, err := os.Stat(apiSocket); err != nil {
		return errors.Is(err, os.ErrNotExist)
	}
	d := net.Dialer{Timeout: 200 * time.Millisecond}
	c, err := d.Dial("unix", apiSocket)
	if err == nil {
		_ = c.Close()
		return false
	}
	return errors.Is(err, os.ErrNotExist) || isConnRefusedErr(err)
}

// RunPausedSnapshot pauses the VM, runs snap to write and tighten the snapshot
// files, and on any failure after pause attempts to resume the VM using a
// 5-second timeout detached from ctx cancellation. If rollback resume also
// fails, both errors are returned via errors.Join.
func RunPausedSnapshot(
	ctx context.Context,
	pause func(context.Context) error,
	snap func(context.Context) error,
	resume func(context.Context) error,
) error {
	if err := pause(ctx); err != nil {
		return err
	}
	if err := snap(ctx); err != nil {
		rctx, rcancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		resumeErr := resume(rctx)
		rcancel()
		if resumeErr != nil {
			return errors.Join(err, fmt.Errorf("resume VM after snapshot failure: %w", resumeErr))
		}
		return err
	}
	return nil
}

// RemovePaths deletes each non-empty path, ignoring missing entries and
// returning the first non-ENOENT error encountered.
func RemovePaths(paths ...string) error {
	var firstErr error
	for _, p := range paths {
		if p == "" {
			continue
		}
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = fmt.Errorf("remove %s: %w", p, err)
		}
	}
	return firstErr
}

// RemoveSocketPaths removes a microvm's API socket, vsock socket, and any
// extra per-session files (such as fc.json), then removes an empty private
// per-session socket directory under .../v/<id>.
func RemoveSocketPaths(apiSock, vsockSock string, extra ...string) error {
	all := make([]string, 0, 2+len(extra))
	all = append(all, apiSock, vsockSock)
	all = append(all, extra...)
	err := RemovePaths(all...)
	for _, s := range []string{apiSock, vsockSock} {
		if s == "" {
			continue
		}
		dir := filepath.Dir(filepath.Clean(s))
		if filepath.Base(filepath.Dir(dir)) == "v" {
			_ = os.Remove(dir)
		}
	}
	return err
}
