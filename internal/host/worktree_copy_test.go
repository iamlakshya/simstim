package host

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
)

// put writes a file with its mode, making its folder.
func put(t *testing.T, p, body string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil { // past the umask
		t.Fatal(err)
	}
}

func symlink(t *testing.T, target, p string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
}

func missing(p string) bool {
	_, err := os.Lstat(p)
	return errors.Is(err, fs.ErrNotExist)
}

// skipReasons maps each skipped entry to its reasons.
func skipReasons(skipped []skippedCopy) map[string]string {
	why := map[string]string{}
	for _, s := range skipped {
		why[s.Path] += s.Why + "\n"
	}
	return why
}

// Spec 19.3, test 1: the copy of .worktreeinclude never follows a symlink
// out of the repository or the worktree, and never replaces a file there.
// Each entry that it skips comes back with its reason.
func TestCopyWorktreeInclude(t *testing.T) {
	base, _ := filepath.EvalSymlinks(t.TempDir())
	root, wt, out := filepath.Join(base, "repo"), filepath.Join(base, "wt"), filepath.Join(base, "outside")
	put(t, filepath.Join(out, ".ssh", "id_ed25519"), "PRIVATE KEY", 0o600)
	put(t, filepath.Join(out, "dir", "x.env"), "outside", 0o644)
	put(t, filepath.Join(root, ".env"), "A=1\n", 0o640)
	put(t, filepath.Join(root, "config", "local.env"), "B=2\n", 0o600)
	put(t, filepath.Join(root, "anchored.env"), "C=3\n", 0o644)
	put(t, filepath.Join(root, "taken.env"), "mine\n", 0o644)
	put(t, filepath.Join(root, "through.env"), "through\n", 0o644)
	put(t, filepath.Join(root, "out", "w.env"), "into a folder out\n", 0o644)
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	symlink(t, filepath.Join(out, ".ssh", "id_ed25519"), filepath.Join(root, "key"))
	symlink(t, "../outside/.ssh/id_ed25519", filepath.Join(root, "rel"))
	symlink(t, filepath.Join(out, "dir"), filepath.Join(root, "linked"))
	symlink(t, ".env", filepath.Join(root, "inside.env"))
	put(t, filepath.Join(wt, "taken.env"), "theirs\n", 0o644)
	symlink(t, filepath.Join(out, "target"), filepath.Join(wt, "through.env"))
	if err := os.MkdirAll(filepath.Join(out, "wdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	symlink(t, filepath.Join(out, "wdir"), filepath.Join(wt, "out")) // a folder of the worktree that leaves it
	put(t, filepath.Join(root, includeFile), strings.Join([]string{
		"# files git ignores", "", ".env", "config/*.env", "/anchored.env", "/etc/passwd", "key", "rel",
		"linked/x.env", "linked/*.env", "inside.env", "taken.env", "through.env", "out/w.env",
		"../x", "./.env", "config/../.env", "//etc/passwd", "sub", "missing.env",
	}, "\n")+"\n", 0o644)

	skipped := copyWorktreeInclude(root, wt)

	for name, want := range map[string]string{".env": "A=1\n", "config/local.env": "B=2\n", "anchored.env": "C=3\n", "taken.env": "theirs\n"} {
		if b, err := os.ReadFile(filepath.Join(wt, name)); err != nil || string(b) != want {
			t.Errorf("%s in the worktree = %q, %v; want %q", name, b, err, want)
		}
	}
	for name, mode := range map[string]os.FileMode{".env": 0o640, "config/local.env": 0o600} {
		if st, err := os.Stat(filepath.Join(wt, name)); err != nil || st.Mode().Perm() != mode {
			t.Errorf("%s has mode %v, want %v (%v)", name, st.Mode().Perm(), mode, err)
		}
	}
	for _, name := range []string{"key", "rel", "linked", "inside.env", "sub", "missing.env", "etc"} {
		if !missing(filepath.Join(wt, name)) {
			t.Errorf("%s was copied into the worktree", name)
		}
	}
	for _, p := range []string{filepath.Join(out, "target"), filepath.Join(out, "wdir", "w.env")} {
		if !missing(p) {
			t.Errorf("the copy wrote through a symlink in the worktree: %s", p)
		}
	}
	why := skipReasons(skipped)
	for name, want := range map[string]string{
		"key": "symbolic link", "rel": "symbolic link", "inside.env": "symbolic link",
		"linked/x.env": "its folder linked cannot be read inside the repository", "linked/*.env": "its folder linked cannot be read inside the repository",
		"taken.env": "already has it", "through.env": "already has it", "out/w.env": "its folder cannot be made in the worktree",
		"../x": "not a path inside", "./.env": "not a path inside", "config/../.env": "not a path inside", "//etc/passwd": "not a path inside",
		"sub": "not a regular file",
	} {
		if !strings.Contains(why[name], want) {
			t.Errorf("skipped %s: %q, want %q", name, why[name], want)
		}
	}
	for _, name := range []string{".env", "config/local.env", "anchored.env", "/anchored.env", "/etc/passwd", "etc/passwd", "missing.env"} {
		if _, ok := why[name]; ok {
			t.Errorf("%s is listed as skipped: %q", name, why[name])
		}
	}

	// A .worktreeinclude that is a symlink is not read at all.
	root2, wt2 := filepath.Join(base, "repo2"), filepath.Join(base, "wt2")
	put(t, filepath.Join(root2, ".env"), "A=1\n", 0o644)
	put(t, filepath.Join(out, "list"), ".env\n", 0o644)
	symlink(t, filepath.Join(out, "list"), filepath.Join(root2, includeFile))
	if err := os.MkdirAll(wt2, 0o755); err != nil {
		t.Fatal(err)
	}
	if s := copyWorktreeInclude(root2, wt2); s != nil || !missing(filepath.Join(wt2, ".env")) {
		t.Errorf("a symlinked .worktreeinclude was read: %+v", s)
	}
}

// A .worktreeinclude over 64 KiB, even a sparse one of 64 GiB, or with more
// than 1000 patterns, is skipped whole, with one entry that says why.
func TestCopyWorktreeIncludeLimits(t *testing.T) {
	base := t.TempDir()
	root, wt := filepath.Join(base, "repo"), filepath.Join(base, "wt")
	put(t, filepath.Join(root, ".env"), "A=1\n", 0o644)
	if err := os.MkdirAll(wt, 0o755); err != nil {
		t.Fatal(err)
	}
	list := filepath.Join(root, includeFile)
	put(t, list, ".env\n", 0o644)
	if err := os.Truncate(list, 64<<30); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if s := copyWorktreeInclude(root, wt); len(s) != 1 || s[0].Path != includeFile || !strings.Contains(s[0].Why, "larger than 64 KiB") || time.Since(start) > 5*time.Second {
		t.Errorf("a sparse .worktreeinclude of 64 GiB: %+v after %s", s, time.Since(start))
	}
	lines := []string{".env"}
	for i := len(lines); i < includeMaxPatterns; i++ {
		lines = append(lines, fmt.Sprintf("missing-%d", i))
	}
	put(t, list, strings.Join(lines, "\n")+"\n", 0o644)
	if s := copyWorktreeInclude(root, wt); s != nil || missing(filepath.Join(wt, ".env")) {
		t.Errorf("1000 patterns: %+v", s)
	}
	_ = os.Remove(filepath.Join(wt, ".env"))
	put(t, list, strings.Join(append(lines, "one-more"), "\n")+"\n", 0o644)
	if s := copyWorktreeInclude(root, wt); len(s) != 1 || !strings.Contains(s[0].Why, "more than 1000 patterns") || !missing(filepath.Join(wt, ".env")) {
		t.Errorf("1001 patterns: %+v", s)
	}
	// A file that grows after the Lstat, here to a sparse 256 MiB, is still
	// read to 64 KiB only: the copy does not hold the rest in memory.
	put(t, list, ".env\n", 0o644)
	old := afterLstat
	defer func() { afterLstat = old }()
	afterLstat = func(name string) {
		if name == includeFile {
			if err := os.Truncate(list, 256<<20); err != nil {
				t.Error(err)
			}
		}
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	s := copyWorktreeInclude(root, wt)
	runtime.ReadMemStats(&after)
	if len(s) != 1 || !strings.Contains(s[0].Why, "larger than 64 KiB") || !missing(filepath.Join(wt, ".env")) {
		t.Errorf("a .worktreeinclude that grew after the Lstat: %+v", s)
	}
	if n := after.TotalAlloc - before.TotalAlloc; n > 16<<20 {
		t.Errorf("the copy allocated %d MiB for a .worktreeinclude that grew", n>>20)
	}
}

// warnSession writes through the log's turnover, so a line that would take
// holder.log past its size starts a new one.
func TestWarnSessionTurnsOverTheLog(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	id := "abcd2345"
	logPath := paths.HolderLog(id)
	put(t, logPath, strings.Repeat("x", holderLogMax-10)+"\n", 0o600)
	logSkippedCopies(id, &GitInfo{skipped: []skippedCopy{{"id", "it is a symbolic link"}}})
	if st, err := os.Stat(logPath + ".1"); err != nil || st.Size() != holderLogMax-9 {
		t.Errorf("holder.log.1: %v, %v", st, err)
	}
	if b, _ := os.ReadFile(logPath); !strings.Contains(string(b), `level=WARN msg="did not copy an entry of .worktreeinclude into the worktree" file=id why="it is a symbolic link"`) || strings.Count(string(b), "\n") != 1 {
		t.Errorf("holder.log = %q", b)
	}
}

// A FIFO that a session swaps in between the Lstat and the open, of
// .worktreeinclude or of a file it lists, cannot hang the copy.
func TestCopyWorktreeIncludeFIFORace(t *testing.T) {
	for _, swapped := range []string{includeFile, ".env"} {
		t.Run(swapped, func(t *testing.T) {
			base := t.TempDir()
			root, wt := filepath.Join(base, "repo"), filepath.Join(base, "wt")
			put(t, filepath.Join(root, ".env"), "A=1\n", 0o644)
			put(t, filepath.Join(root, includeFile), ".env\n", 0o644)
			if err := os.MkdirAll(wt, 0o755); err != nil {
				t.Fatal(err)
			}
			fifo := filepath.Join(root, swapped)
			old := afterLstat
			afterLstat = func(name string) {
				if name == swapped {
					_ = os.Remove(fifo)
					if err := syscall.Mkfifo(fifo, 0o644); err != nil {
						t.Error(err)
					}
				}
			}
			defer func() { afterLstat = old }()
			done := make(chan []skippedCopy, 1)
			go func() { done <- copyWorktreeInclude(root, wt) }()
			select {
			case s := <-done:
				if len(s) != 1 || s[0].Path != swapped || s[0].Why != "it changed while it was copied" || !missing(filepath.Join(wt, ".env")) {
					t.Errorf("skipped = %+v", s)
				}
			case <-time.After(10 * time.Second):
				// Let the blocked open go, so the test can end.
				if f, err := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
					f.Close()
				}
				t.Fatal("the copy blocked on a FIFO")
			}
		})
	}
}

func TestCopyWorktreeIncludeBudgetsAndRootError(t *testing.T) {
	t.Run("unopenable_root_reported", func(t *testing.T) {
		wt := t.TempDir()
		s := copyWorktreeInclude(filepath.Join(t.TempDir(), "does-not-exist"), wt)
		if len(s) != 1 || s[0].Path != includeFile || !strings.Contains(s[0].Why, "repository cannot be opened") {
			t.Fatalf("skipped = %+v, want repository-open error", s)
		}
	})

	t.Run("file_and_total_byte_caps", func(t *testing.T) {
		base := t.TempDir()
		root, wt := filepath.Join(base, "repo"), filepath.Join(base, "wt")
		if err := os.MkdirAll(wt, 0o755); err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(root, "a.bin"), strings.Repeat("a", 60), 0o644)
		put(t, filepath.Join(root, "b.bin"), strings.Repeat("b", 60), 0o644)
		put(t, filepath.Join(root, "big.bin"), "x", 0o644)
		if err := os.Truncate(filepath.Join(root, "big.bin"), 200); err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(root, includeFile), "big.bin\na.bin\nb.bin\n", 0o644)

		lim := includeLimits{
			maxDirEntries: 100,
			maxMatches:    100,
			maxFileBytes:  100,
			maxTotalBytes: 100,
			deadline:      time.Now().Add(time.Minute),
		}
		skipped := copyWorktreeIncludeWithLimits(root, wt, lim)
		why := skipReasons(skipped)
		if !strings.Contains(why["big.bin"], "per-file copy limit") || !missing(filepath.Join(wt, "big.bin")) {
			t.Errorf("big.bin skip = %q, missing=%v", why["big.bin"], missing(filepath.Join(wt, "big.bin")))
		}
		if missing(filepath.Join(wt, "a.bin")) {
			t.Error("a.bin should have been copied")
		}
		if !strings.Contains(why["b.bin"], "total copy limit") || !missing(filepath.Join(wt, "b.bin")) {
			t.Errorf("b.bin skip = %q, missing=%v", why["b.bin"], missing(filepath.Join(wt, "b.bin")))
		}
	})

	t.Run("file_growing_after_lstat_bounded", func(t *testing.T) {
		base := t.TempDir()
		root, wt := filepath.Join(base, "repo"), filepath.Join(base, "wt")
		if err := os.MkdirAll(wt, 0o755); err != nil {
			t.Fatal(err)
		}
		growPath := filepath.Join(root, "grow.bin")
		put(t, growPath, "ok", 0o644)
		// after.bin fits within maxFileBytes (40 KiB) and maxTotalBytes (48 KiB)
		// on its own, but not after grow.bin writes a 32 KiB chunk before tripping
		// the per-file cap; failed writes must still count against maxTotalBytes.
		put(t, filepath.Join(root, "after.bin"), strings.Repeat("b", 24<<10), 0o644)
		put(t, filepath.Join(root, includeFile), "grow.bin\nafter.bin\n", 0o644)

		old := afterLstat
		defer func() { afterLstat = old }()
		afterLstat = func(name string) {
			if name == "grow.bin" {
				_ = os.Truncate(growPath, 80<<10)
			}
		}
		lim := includeLimits{
			maxDirEntries: 100,
			maxMatches:    100,
			maxFileBytes:  40 << 10,
			maxTotalBytes: 48 << 10,
			deadline:      time.Now().Add(time.Minute),
		}
		skipped := copyWorktreeIncludeWithLimits(root, wt, lim)
		why := skipReasons(skipped)
		if !strings.Contains(why["grow.bin"], "per-file copy limit") || !missing(filepath.Join(wt, "grow.bin")) {
			t.Errorf("grow.bin skip = %q, missing=%v", why["grow.bin"], missing(filepath.Join(wt, "grow.bin")))
		}
		if !strings.Contains(why["after.bin"], "total copy limit") || !missing(filepath.Join(wt, "after.bin")) {
			t.Errorf("after.bin skip = %q, missing=%v (failed grow.bin write should charge total copy budget)", why["after.bin"], missing(filepath.Join(wt, "after.bin")))
		}
	})

	t.Run("dir_entries_and_match_caps", func(t *testing.T) {
		base := t.TempDir()
		root, wt := filepath.Join(base, "repo"), filepath.Join(base, "wt")
		if err := os.MkdirAll(wt, 0o755); err != nil {
			t.Fatal(err)
		}
		for i := range 5 {
			put(t, filepath.Join(root, "many", fmt.Sprintf("f%d.env", i)), "x", 0o644)
			put(t, filepath.Join(root, "match", fmt.Sprintf("m%d.env", i)), "x", 0o644)
		}
		put(t, filepath.Join(root, includeFile), "many/*.env\nmatch/*.env\n", 0o644)
		lim := includeLimits{
			maxDirEntries: 3,
			maxMatches:    2,
			maxFileBytes:  1024,
			maxTotalBytes: 4096,
			deadline:      time.Now().Add(time.Minute),
		}
		skipped := copyWorktreeIncludeWithLimits(root, wt, lim)
		why := skipReasons(skipped)
		if !strings.Contains(why["many/*.env"], "more than 3 entries") {
			t.Errorf("many/*.env skip = %q, want entry cap", why["many/*.env"])
		}
		// Match cap exercised with higher dir entry cap.
		lim.maxDirEntries = 10
		skipped = copyWorktreeIncludeWithLimits(root, wt, lim)
		why = skipReasons(skipped)
		if !strings.Contains(why["many/*.env"], "more than 2 paths") {
			t.Errorf("many/*.env match cap skip = %q", why["many/*.env"])
		}
	})

	t.Run("expired_deadline_stops_copy", func(t *testing.T) {
		base := t.TempDir()
		root, wt := filepath.Join(base, "repo"), filepath.Join(base, "wt")
		if err := os.MkdirAll(wt, 0o755); err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(root, ".env"), "A=1\n", 0o644)
		put(t, filepath.Join(root, includeFile), ".env\n", 0o644)
		lim := defaultIncludeLimits(time.Now())
		lim.deadline = time.Now().Add(-time.Second)
		skipped := copyWorktreeIncludeWithLimits(root, wt, lim)
		if len(skipped) != 1 || !strings.Contains(skipped[0].Why, "deadline") || !missing(filepath.Join(wt, ".env")) {
			t.Fatalf("expired deadline skipped = %+v, missing=%v", skipped, missing(filepath.Join(wt, ".env")))
		}
	})
}

// A FIFO swapped in place of an intermediate traversal directory between glob
// discovery and directory open must not block the copy.
func TestCopyWorktreeIncludeDirToFIFORace(t *testing.T) {
	base := t.TempDir()
	root, wt := filepath.Join(base, "repo"), filepath.Join(base, "wt")
	put(t, filepath.Join(root, "sub", "a.env"), "A=1\n", 0o644)
	put(t, filepath.Join(root, includeFile), "sub/*.env\n", 0o644)
	if err := os.MkdirAll(wt, 0o755); err != nil {
		t.Fatal(err)
	}

	subPath := filepath.Join(root, "sub")
	old := beforeOpenDir
	beforeOpenDir = func(dir string) {
		if dir == "sub" {
			_ = os.RemoveAll(subPath)
			if err := syscall.Mkfifo(subPath, 0o644); err != nil {
				t.Error(err)
			}
		}
	}
	defer func() { beforeOpenDir = old }()

	done := make(chan []skippedCopy, 1)
	go func() { done <- copyWorktreeInclude(root, wt) }()
	select {
	case s := <-done:
		why := skipReasons(s)
		if !strings.Contains(why["sub/*.env"], "changed while it was copied") || !missing(filepath.Join(wt, "sub", "a.env")) {
			t.Fatalf("dir-to-FIFO race skipped = %+v", s)
		}
	case <-time.After(10 * time.Second):
		if f, err := os.OpenFile(subPath, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			f.Close()
		}
		t.Fatal("glob traversal blocked on a directory replaced with a FIFO")
	}
}
