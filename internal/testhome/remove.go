package testhome

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
)

var (
	exitMu    sync.Mutex
	exitHooks []func()
	isolated  bool
)

// Active reports whether this test process owns an isolated testhome root
// whose cleanup will run before the test binary exits.
func Active() bool {
	exitMu.Lock()
	defer exitMu.Unlock()
	return isolated
}

// OnExit registers fn to run when Isolate's cleanup runs, before the test
// binary exits and before testhome removes its own root folder. Hooks run
// in reverse registration order.
func OnExit(fn func()) {
	if fn == nil {
		return
	}
	exitMu.Lock()
	exitHooks = append(exitHooks, fn)
	exitMu.Unlock()
}

func setActive(v bool) {
	exitMu.Lock()
	isolated = v
	exitMu.Unlock()
}

func runExitHooks() {
	exitMu.Lock()
	hooks := exitHooks
	exitHooks = nil
	isolated = false
	exitMu.Unlock()
	for i := len(hooks) - 1; i >= 0; i-- {
		hooks[i]()
	}
}

// RemoveAll removes path even when it contains read-only files or directories
// (such as sealed rootfs trees or Go module caches), without following
// symbolic links.
func RemoveAll(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		if fi.IsDir() {
			_ = os.Chmod(path, 0o700) //nolint:gosec // G302: restore owner rwx so RemoveAll can delete read-only test directories
			if root, oerr := os.OpenRoot(path); oerr == nil {
				makeRootWritable(root, ".")
				_ = root.Close()
			}
		} else if runtime.GOOS == "windows" && fi.Mode().IsRegular() {
			_ = os.Chmod(path, 0o600)
		}
	}
	if err := os.RemoveAll(path); err != nil {
		return fmt.Errorf("remove %s: %w", path, err)
	}
	return nil
}

func makeRootWritable(root *os.Root, rel string) {
	f, err := root.Open(rel)
	if err != nil {
		return
	}
	entries, err := f.ReadDir(-1)
	_ = f.Close()
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.Type()&os.ModeSymlink != 0 {
			continue
		}
		sub := e.Name()
		if rel != "." {
			sub = rel + "/" + sub
		}
		if e.IsDir() {
			_ = root.Chmod(sub, 0o700)
			makeRootWritable(root, sub)
			continue
		}
		// Only Windows requires clearing the read-only attribute on regular
		// files before unlinking. On Unix, unlinking depends only on directory
		// write permissions, and chmodding regular files would strip +x or
		// mutate sealed modes through hard links (such as hosttest.Install and
		// imagetest.SeedStore).
		if runtime.GOOS == "windows" && e.Type().IsRegular() {
			_ = root.Chmod(sub, 0o600)
		}
	}
}

// TempDir makes a short temporary folder for t, suitable for Unix sockets on
// macOS and Linux, and removes it on cleanup even when it holds read-only
// files or directories.
func TempDir(t testing.TB, prefix string) string {
	t.Helper()
	dir, err := ShortTempDir(strings.TrimSuffix(prefix, "*"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := RemoveAll(dir); err != nil {
			t.Errorf("remove temporary folder %s: %v", dir, err)
		}
	})
	return dir
}
