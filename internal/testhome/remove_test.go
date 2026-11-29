package testhome

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
)

func TestRemoveAllRestoresWritePermissionsAndSkipsSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX directory permission modes do not apply on Windows")
	}
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(outside, 0o700) })

	target := filepath.Join(base, "sealed")
	nested := filepath.Join(target, "a", "b")
	if err := os.MkdirAll(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(nested, "data.txt")
	if err := os.WriteFile(file, []byte("read-only\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(target, "escape")); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{nested, filepath.Dir(nested), target} {
		if err := os.Chmod(d, 0o555); err != nil {
			t.Fatal(err)
		}
	}

	if err := RemoveAll(target); err != nil {
		t.Fatalf("RemoveAll(sealed): %v", err)
	}
	if _, err := os.Lstat(target); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("sealed tree still exists after RemoveAll: %v", err)
	}
	fi, err := os.Stat(outside)
	if err != nil {
		t.Fatalf("outside dir missing: %v", err)
	}
	if fi.Mode().Perm() != 0o555 {
		t.Fatalf("outside dir mode = %o, want 0555 (symlink must not be followed)", fi.Mode().Perm())
	}
	if err := RemoveAll(filepath.Join(base, "does-not-exist")); err != nil {
		t.Fatalf("RemoveAll(missing) = %v, want nil", err)
	}
}

func TestRemoveAllPreservesHardLinkedExecutableMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX execute bits do not apply on Windows")
	}
	base := t.TempDir()
	orig := filepath.Join(base, "orig-bin")
	if err := os.WriteFile(orig, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(base, "victim")
	if err := os.MkdirAll(victim, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(orig, filepath.Join(victim, "linked-bin")); err != nil {
		t.Fatal(err)
	}
	if err := RemoveAll(victim); err != nil {
		t.Fatalf("RemoveAll(victim): %v", err)
	}
	fi, err := os.Stat(orig)
	if err != nil {
		t.Fatalf("stat orig-bin: %v", err)
	}
	if fi.Mode().Perm() != 0o755 {
		t.Fatalf("hard-linked executable mode = %o, want 0755", fi.Mode().Perm())
	}
}

func TestTempDirCleansUpReadOnlyFilesAndDirs(t *testing.T) {
	var created string
	t.Run("subtest", func(t *testing.T) {
		created = TempDir(t, "ro*")
		if strings.Contains(filepath.Base(created), "*") {
			t.Fatalf("TempDir kept wildcard in name: %s", created)
		}
		if runtime.GOOS != "windows" && len(created) > maxRoot {
			t.Fatalf("TempDir %s has %d bytes, want <= %d", created, len(created), maxRoot)
		}
		nested := filepath.Join(created, "sub")
		if err := os.MkdirAll(nested, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(nested, "f"), []byte("x"), 0o444); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(nested, 0o555); err != nil {
				t.Fatal(err)
			}
		}
	})
	if _, err := os.Lstat(created); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("TempDir %s still exists after subtest cleanup: %v", created, err)
	}
}

func TestMainLeavesTempDirEmpty(t *testing.T) {
	if os.Getenv("TESTHOME_EMPTY_CHILD") == "1" {
		if !Active() {
			t.Fatal("Active() = false inside testhome.Main child")
		}
		Check(t, os.Getenv("XDG_RUNTIME_DIR"))
		d := TempDir(t, "td")
		sub := filepath.Join(d, "ro")
		if err := os.MkdirAll(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sub, "f"), []byte("v"), 0o444); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(sub, 0o555); err != nil {
				t.Fatal(err)
			}
		}
		cache, err := os.MkdirTemp("", "exit-cache-*")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cache, "c"), []byte("x"), 0o444); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(cache, 0o555); err != nil {
				t.Fatal(err)
			}
		}
		OnExit(func() { _ = RemoveAll(cache) })
		return
	}

	tmp := shortChildTmp(t)
	quiet, ok := goQuiet()
	if !ok {
		t.Fatal("no config folder for the child's go command")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestMainLeavesTempDirEmpty$", "-test.v")
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if name != rootVar && name != "XDG_RUNTIME_DIR" && name != "TMPDIR" && name != "TEMP" && name != "TMP" && name != "TESTHOME_EMPTY_CHILD" {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(append(cmd.Env, quiet...), "TMPDIR="+tmp, "TEMP="+tmp, "TMP="+tmp, "TESTHOME_EMPTY_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child failed: %v\n%s", err, out)
	}
	entries, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("child left temporary entries in %s: %v", tmp, names)
	}
}

func shortChildTmp(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		return TempDir(t, "em")
	}
	base, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil || len(base)+1+5 > 25 {
		base = "/tmp"
	}
	for range 1000 {
		dir := filepath.Join(base, "e"+compactSuffix()[:4])
		if err := os.Mkdir(dir, 0o700); err != nil {
			if os.IsExist(err) {
				continue
			}
			t.Fatal(err)
		}
		resolved, err := filepath.EvalSymlinks(dir)
		if err != nil {
			_ = RemoveAll(dir)
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := RemoveAll(resolved); err != nil {
				t.Errorf("remove child tmp %s: %v", resolved, err)
			}
		})
		return resolved
	}
	t.Fatal("could not create short child temp folder")
	return ""
}

func TestWithCleanTmpScriptDetectsLeaks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script check runs on Unix")
	}
	script := filepath.Join("..", "..", "scripts", "with-clean-tmp.sh")
	if _, err := os.Stat(script); err != nil {
		t.Fatalf("missing %s: %v", script, err)
	}
	if out, err := exec.Command(script, "sh", "-c", `d=$(mktemp -d "$TMPDIR/ok.XXXXXX") && rmdir "$d"`).CombinedOutput(); err != nil {
		t.Fatalf("clean command failed: %v\n%s", err, out)
	}
	out, err := exec.Command(script, "sh", "-c", `mkdir "$TMPDIR/leaked-dir"`).CombinedOutput()
	if err == nil {
		t.Fatalf("leaking command unexpectedly passed:\n%s", out)
	}
	if !strings.Contains(string(out), "leaked-dir") || !strings.Contains(string(out), "Try:") {
		t.Fatalf("leaking command output = %q, want leaked-dir and Try: hint", string(out))
	}
	fallback := brand.Name + "-m-501-deadbeef"
	out, err = exec.Command(script, "sh", "-c", `mkdir -p "$TMPDIR/`+fallback+`" && : > "$TMPDIR/`+fallback+`/homes.json"`).CombinedOutput()
	if err == nil {
		t.Fatalf("mutagen fallback leak unexpectedly passed:\n%s", out)
	}
	if !strings.Contains(string(out), fallback) || !strings.Contains(string(out), "Try:") {
		t.Fatalf("mutagen fallback leak output = %q, want %s and Try: hint", string(out), fallback)
	}
}
