package host

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
	"time"
)

// The copy of .worktreeinclude into a new worktree (spec 19.3). A session
// can write the repository, so the copy treats it as hostile: it never
// follows a symlink out of the repository or the worktree, never blocks on
// a special file, and bounds pattern reading, matching, copying and time.

// The limits of .worktreeinclude, project choices. Over includeMaxBytes or
// includeMaxPatterns, the copy skips the whole file; over the match, directory,
// byte or time budgets, it skips remaining entries and records why.
const (
	includeMaxBytes      = 64 << 10
	includeMaxPatterns   = 1000
	includeMaxDirEntries = 4096
	includeMaxMatches    = 1000
	includeMaxFileBytes  = 16 << 20
	includeMaxTotalBytes = 64 << 20
	includeCopyTimeout   = 30 * time.Second
)

type includeLimits struct {
	maxDirEntries int
	maxMatches    int
	maxFileBytes  int64
	maxTotalBytes int64
	deadline      time.Time
}

type includeBudget struct {
	lim         includeLimits
	matched     int
	copiedBytes int64
}

func defaultIncludeLimits(now time.Time) includeLimits {
	return includeLimits{
		maxDirEntries: includeMaxDirEntries,
		maxMatches:    includeMaxMatches,
		maxFileBytes:  includeMaxFileBytes,
		maxTotalBytes: includeMaxTotalBytes,
		deadline:      now.Add(includeCopyTimeout),
	}
}

func (b *includeBudget) timedOut() bool {
	return !b.lim.deadline.IsZero() && time.Now().After(b.lim.deadline)
}

var (
	errIncludeOverLimit = errors.New("byte limit exceeded")
	errIncludeDeadline  = errors.New("copy deadline passed")
)

// includeFile is the list of files to copy, at the repository's top level.
const includeFile = ".worktreeinclude"

// skippedCopy is an entry of .worktreeinclude that was not copied, and why.
type skippedCopy struct{ Path, Why string }

// afterLstat runs between the Lstat of a file to read and its open. Tests
// swap the file there, as a session could.
var afterLstat = func(string) {}

// copyWorktreeInclude copies the files that .worktreeinclude lists, such as
// .env, which git ignores, from the repository at root into the new worktree
// wt. It reads and writes through os.Root, copies only regular files, and
// never replaces a file that the worktree has. It returns each entry it did
// not copy, and why.
func copyWorktreeInclude(root, wt string) []skippedCopy {
	return copyWorktreeIncludeWithLimits(root, wt, defaultIncludeLimits(time.Now()))
}

func copyWorktreeIncludeWithLimits(root, wt string, lim includeLimits) []skippedCopy {
	src, err := os.OpenRoot(root)
	if err != nil {
		return []skippedCopy{{includeFile, "the repository cannot be opened: " + err.Error()}}
	}
	defer src.Close()
	patterns, skip := includePatterns(src)
	if skip != nil {
		return []skippedCopy{*skip}
	}
	if len(patterns) == 0 {
		return nil
	}
	dst, err := os.OpenRoot(wt)
	if err != nil {
		return []skippedCopy{{includeFile, "the worktree cannot be opened: " + err.Error()}}
	}
	defer dst.Close()
	budget := &includeBudget{lim: lim}
	var skipped []skippedCopy
	done := map[string]bool{}
	for _, line := range patterns {
		if budget.timedOut() {
			skipped = append(skipped, skippedCopy{includeFile, "the copy deadline passed, so remaining entries were skipped"})
			return skipped
		}
		names, skips := includeMatches(src, line, budget)
		skipped = append(skipped, skips...)
		for _, name := range names {
			if budget.timedOut() {
				skipped = append(skipped, skippedCopy{includeFile, "the copy deadline passed, so remaining entries were skipped"})
				return skipped
			}
			if done[name] {
				continue
			}
			if budget.matched >= budget.lim.maxMatches {
				skipped = append(skipped, skippedCopy{includeFile, fmt.Sprintf("more than %d files matched, so remaining entries were skipped", budget.lim.maxMatches)})
				return skipped
			}
			done[name] = true
			budget.matched++
			if why := copyInto(src, dst, name, budget); why != "" {
				skipped = append(skipped, skippedCopy{name, why})
			}
		}
	}
	return skipped
}

// includePatterns reads the patterns of .worktreeinclude, one a line,
// without empty lines and comments. It reads the file only when it is a
// regular file, and skips all of it when it is over a limit.
func includePatterns(src *os.Root) ([]string, *skippedCopy) {
	st, err := src.Lstat(includeFile)
	if err != nil || !st.Mode().IsRegular() {
		return nil, nil
	}
	tooBig := &skippedCopy{includeFile, fmt.Sprintf("it is larger than %d KiB, so none of it is read", includeMaxBytes>>10)}
	if st.Size() > includeMaxBytes {
		return nil, tooBig
	}
	afterLstat(includeFile)
	f, why := openRegular(src, includeFile, st)
	if f == nil {
		return nil, &skippedCopy{includeFile, why}
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, includeMaxBytes+1))
	switch {
	case err != nil:
		return nil, &skippedCopy{includeFile, "it cannot be read: " + err.Error()}
	case len(b) > includeMaxBytes:
		return nil, tooBig
	}
	var out []string
	for line := range strings.Lines(string(b)) {
		if line = strings.TrimSpace(line); line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(out) == includeMaxPatterns {
			return nil, &skippedCopy{includeFile, fmt.Sprintf("it lists more than %d patterns, so none is copied", includeMaxPatterns)}
		}
		out = append(out, line)
	}
	return out, nil
}

// includeMatches lists the paths in the repository that a line of
// .worktreeinclude names. One leading "/" anchors the pattern to the top
// level, as in .gitignore. A pattern that is not a path inside the
// repository, such as ../x or a/../x, names none, and says why.
func includeMatches(src *os.Root, line string, budget *includeBudget) ([]string, []skippedCopy) {
	p := strings.TrimPrefix(line, "/")
	if !fs.ValidPath(p) || p == "." {
		return nil, []skippedCopy{{line, "the pattern is not a path inside the repository"}}
	}
	return globRoot(src, line, p, budget)
}

// globRoot lists the paths in src that the pattern p matches, as fs.Glob
// does, but one folder at a time. A folder that the walk cannot enter, such
// as a symlink that leaves the repository, is a skipped entry with its
// reason, where fs.Glob would leave it out without a word.
func globRoot(src *os.Root, line, p string, budget *includeBudget) (names []string, skipped []skippedCopy) {
	elems := strings.Split(p, "/")
	dirs := []string{"."}
	for i, elem := range elems {
		isLast := i == len(elems)-1
		var stepSkips []skippedCopy
		var timedOut bool
		dirs, stepSkips, timedOut = globRootLevel(src, line, dirs, elem, isLast, budget)
		skipped = append(skipped, stepSkips...)
		if timedOut {
			return nil, skipped
		}
	}
	return dirs, skipped
}

func globRootLevel(src *os.Root, line string, dirs []string, elem string, isLast bool, budget *includeBudget) (next []string, skipped []skippedCopy, timedOut bool) {
	capped := false
	for _, dir := range dirs {
		if budget.timedOut() {
			return nil, append(skipped, skippedCopy{line, "the copy deadline passed"}), true
		}
		found, why := globElem(src, dir, elem, budget)
		if why != "" {
			skipped = append(skipped, skippedCopy{line, why})
			continue
		}
		var stepSkips []skippedCopy
		next, stepSkips, capped = appendGlobMatches(src, line, found, isLast, budget.lim.maxMatches, next)
		skipped = append(skipped, stepSkips...)
		if capped {
			break
		}
	}
	if capped {
		skipped = append(skipped, skippedCopy{line, fmt.Sprintf("it matches more than %d paths, so remaining matches were skipped", budget.lim.maxMatches)})
	}
	return next, skipped, false
}

func appendGlobMatches(src *os.Root, line string, found []string, isLast bool, limit int, next []string) ([]string, []skippedCopy, bool) {
	var skipped []skippedCopy
	for _, name := range found {
		if len(next) >= limit {
			return next, skipped, true
		}
		if isLast {
			next = append(next, name)
			continue
		}
		st, err := src.Stat(name) // follows a symlink that stays inside
		switch {
		case errors.Is(err, fs.ErrNotExist): // a dangling symlink
		case err != nil:
			skipped = append(skipped, skippedCopy{line, "its folder " + name + " cannot be read inside the repository: " + err.Error()})
		case st.IsDir():
			next = append(next, name)
		}
	}
	return next, skipped, false
}

// globElem lists the paths in the folder dir whose names elem, one element
// of a pattern, matches. It returns why it cannot, or "".
func globElem(src *os.Root, dir, elem string, budget *includeBudget) ([]string, string) {
	if budget.timedOut() {
		return nil, "the copy deadline passed"
	}
	join := func(name string) string {
		if dir == "." {
			return name
		}
		return dir + "/" + name
	}
	if !strings.ContainsAny(elem, `*?[\`) {
		// Lstat: a symlink at the end is a match, and the copy says why it
		// skips it.
		if _, err := src.Lstat(join(elem)); errors.Is(err, fs.ErrNotExist) {
			return nil, ""
		}
		return []string{join(elem)}, ""
	}
	if _, err := path.Match(elem, ""); err != nil {
		return nil, "the pattern is not valid: " + err.Error()
	}
	f, why := openDir(src, dir)
	if why != "" {
		return nil, why
	}
	defer f.Close()
	entries, err := f.ReadDir(budget.lim.maxDirEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, "its folder " + dir + " cannot be read inside the repository: " + err.Error()
	}
	if len(entries) > budget.lim.maxDirEntries {
		return nil, fmt.Sprintf("its folder %s has more than %d entries", dir, budget.lim.maxDirEntries)
	}
	slices.SortFunc(entries, func(a, b fs.DirEntry) int {
		return strings.Compare(a.Name(), b.Name())
	})
	var out []string
	for _, e := range entries {
		if ok, _ := path.Match(elem, e.Name()); ok {
			out = append(out, join(e.Name()))
		}
	}
	return out, ""
}

// beforeOpenDir runs right before openDir opens a directory during glob
// traversal. Tests use it to swap a directory with a FIFO after discovery.
var beforeOpenDir func(dir string)

// openDir opens dir inside src without blocking and requiring a directory, so
// a FIFO swapped in after glob discovery cannot hang the copy.
func openDir(src *os.Root, dir string) (*os.File, string) {
	if beforeOpenDir != nil {
		beforeOpenDir(dir)
	}
	f, err := src.OpenFile(dir, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_DIRECTORY, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOTDIR) {
			return nil, "its folder " + dir + " changed while it was copied"
		}
		return nil, "its folder " + dir + " cannot be read inside the repository: " + err.Error()
	}
	if st, err := f.Stat(); err != nil || !st.IsDir() {
		f.Close()
		return nil, "its folder " + dir + " changed while it was copied"
	}
	return f, ""
}

// openRegular opens name in r for reading, where st is its Lstat. It opens
// without blocking, so that a FIFO swapped in after the Lstat cannot hang
// it, and then checks that the open file is the regular file that st
// describes. It returns the file, or why it did not open it.
func openRegular(r *os.Root, name string, st fs.FileInfo) (*os.File, string) {
	f, err := r.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, "it cannot be read inside the repository: " + err.Error()
	}
	if now, err := f.Stat(); err != nil || !now.Mode().IsRegular() || !os.SameFile(st, now) {
		f.Close()
		return nil, "it changed while it was copied"
	}
	return f, ""
}

// copyInto copies the regular file name from the root src to the same name
// in the root dst, with its permission bits. It returns why it did not, or "".
func copyInto(src, dst *os.Root, name string, budget *includeBudget) string {
	st, err := src.Lstat(name)
	switch {
	case err != nil:
		return "it cannot be read inside the repository: " + err.Error()
	case st.Mode()&fs.ModeSymlink != 0:
		return "it is a symbolic link, and only regular files are copied"
	case !st.Mode().IsRegular():
		return "it is not a regular file"
	case st.Size() > budget.lim.maxFileBytes:
		return fmt.Sprintf("it is larger than the %d-byte per-file copy limit", budget.lim.maxFileBytes)
	case st.Size() > budget.lim.maxTotalBytes-budget.copiedBytes:
		return fmt.Sprintf("copying it would exceed the %d-byte total copy limit", budget.lim.maxTotalBytes)
	}
	afterLstat(name)
	in, why := openRegular(src, name, st)
	if in == nil {
		return why
	}
	defer in.Close()
	if dir := path.Dir(name); dir != "." {
		if err := dst.MkdirAll(dir, 0o700); err != nil {
			return "its folder cannot be made in the worktree: " + err.Error()
		}
	}
	out, err := dst.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return "the worktree already has it"
	}
	if err != nil {
		return "it cannot be written in the worktree: " + err.Error()
	}
	remTotal := budget.lim.maxTotalBytes - budget.copiedBytes
	limit := min(budget.lim.maxFileBytes, remTotal)
	n, err := copyBounded(out, in, limit, budget.lim.deadline)
	budget.copiedBytes += n
	if err == nil {
		err = out.Chmod(st.Mode().Perm())
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = dst.Remove(name)
		switch {
		case errors.Is(err, errIncludeDeadline):
			return "the copy deadline passed"
		case errors.Is(err, errIncludeOverLimit):
			if remTotal < budget.lim.maxFileBytes {
				return fmt.Sprintf("copying it would exceed the %d-byte total copy limit", budget.lim.maxTotalBytes)
			}
			return fmt.Sprintf("it is larger than the %d-byte per-file copy limit", budget.lim.maxFileBytes)
		default:
			return "it could not be copied: " + err.Error()
		}
	}
	return ""
}

func copyBounded(dst io.Writer, src io.Reader, maxBytes int64, deadline time.Time) (int64, error) {
	buf := make([]byte, 32<<10)
	var written int64
	for {
		if !deadline.IsZero() && time.Now().After(deadline) {
			return written, errIncludeDeadline
		}
		nr, rerr := src.Read(buf)
		if nr > 0 {
			if written+int64(nr) > maxBytes {
				return written, errIncludeOverLimit
			}
			nw, werr := dst.Write(buf[:nr])
			written += int64(nw)
			if werr != nil {
				return written, fmt.Errorf("write worktree copy: %w", werr)
			}
			if nw != nr {
				return written, io.ErrShortWrite
			}
		}
		if errors.Is(rerr, io.EOF) {
			return written, nil
		}
		if rerr != nil {
			return written, fmt.Errorf("read worktree source: %w", rerr)
		}
	}
}

// logSkippedCopies writes a line to the session's log for each entry of
// .worktreeinclude that its new worktree did not get. The start calls it
// before the holder opens the log.
func logSkippedCopies(id string, g *GitInfo) {
	if g == nil {
		return
	}
	for _, s := range g.skipped {
		warnSession(id, "did not copy an entry of .worktreeinclude into the worktree", "file", s.Path, "why", s.Why)
	}
}
