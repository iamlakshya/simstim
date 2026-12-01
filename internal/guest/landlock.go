package guest

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/wall/process"
)

const (
	wallNoneLockTimeout   = 10 * time.Second
	wallNoneLockPollDelay = 25 * time.Millisecond
)

// lockWallNoneRunDir serialises guest init instances sharing runDir across a
// sudden supervisor crash (SIGKILL) and immediate restore so an exiting holder
// from the old run never removes the new holder's sockets.
func lockWallNoneRunDir(runDir string) (*os.File, error) {
	return lockWallNoneRunDirTimeout(runDir, wallNoneLockTimeout)
}

func lockWallNoneRunDirTimeout(runDir string, timeout time.Duration) (*os.File, error) {
	root, err := os.OpenRoot(runDir)
	if err != nil {
		return nil, fmt.Errorf("guest: open init dir: %w. Try: check permissions on %s", err, runDir)
	}
	f, err := root.OpenFile("init.lock", os.O_CREATE|os.O_RDWR, 0o600)
	_ = root.Close()
	if err != nil {
		return nil, fmt.Errorf("guest: open init lock: %w. Try: check permissions on %s", err, runDir)
	}
	deadline := time.Now().Add(timeout)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return f, nil
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			if time.Now().After(deadline) {
				_ = f.Close()
				return nil, fmt.Errorf("guest: timed out waiting for init lock in %s after %s. Try: check for a stuck session process holding init.lock", runDir, timeout)
			}
			time.Sleep(wallNoneLockPollDelay)
			continue
		}
		_ = f.Close()
		return nil, fmt.Errorf("guest: lock init dir: %w. Try: check permissions on %s", err, runDir)
	}
}

func parseWallFlag(args []string) (string, error) {
	var mode string
	for i := 0; i < len(args); i++ {
		a := args[i]
		var val string
		switch {
		case a == "--wall":
			if i+1 >= len(args) {
				return "", fmt.Errorf("guest: --wall requires a value. Try: pass --wall %s", api.LevelNone)
			}
			i++
			val = args[i]
		case strings.HasPrefix(a, "--wall="):
			val = strings.TrimPrefix(a, "--wall=")
		default:
			continue
		}
		val = strings.ToLower(strings.TrimSpace(val))
		if val != api.LevelNone {
			return "", fmt.Errorf("guest: unsupported --wall %q. Try: pass --wall %s", val, api.LevelNone)
		}
		mode = val
	}
	return mode, nil
}

// applyWallLandlock applies the process-wall Landlock ruleset if passed via
// environment, before wall-init attaches to fd 3 or reads any link frames
// (reuse.md Part A §1).
func applyWallLandlock() error {
	cfg, ok, err := process.LandlockFromEnv()
	if !ok {
		return nil
	}
	if err != nil {
		return err
	}
	envVar := process.LandlockEnvVar()
	_ = os.Unsetenv(envVar)
	if err := process.ApplyLandlock(cfg); err != nil {
		return err
	}
	prefix := envVar + "="
	cleanEnv := make([]string, 0, len(os.Environ()))
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, prefix) {
			cleanEnv = append(cleanEnv, kv)
		}
	}
	return reexecAfterLandlock(cleanEnv)
}

func guestHolderEnv(sock, hookSock, manifestPath, logPath string, wallNone bool) []string {
	env := []string{
		brand.Env("GUEST_SOCKET") + "=" + sock,
		brand.Env("GUEST_HOOK_SOCKET") + "=" + hookSock,
		brand.Env("GUEST_MANIFEST") + "=" + manifestPath,
		brand.Env("GUEST_LOG") + "=" + logPath,
		brand.Env("GUEST_EVENTS_FD") + "=3",
	}
	keys := []string{"PATH", "HOME", "GORACE", "GOCOVERDIR"}
	if wallNone {
		keys = append(keys, "TMPDIR", "XDG_STATE_HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR")
	}
	for _, k := range keys {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func withEnvVar(env []string, key, val string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if !strings.HasPrefix(kv, prefix) {
			out = append(out, kv)
		}
	}
	return append(out, prefix+val)
}

// copyOneWay copies src into dst and half-closes dst's write side if supported.
func copyOneWay(dst io.Writer, src io.Reader) {
	_, _ = io.Copy(dst, src)
	if cw, ok := dst.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}
