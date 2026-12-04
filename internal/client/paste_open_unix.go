//go:build !windows

package client

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// checkedBaseDir holds an open directory handle whose entire ancestor chain
// from / was traversed with O_NOFOLLOW|O_DIRECTORY and verified not to enter
// any private folder. Relative opens stay pinned to that directory even if its
// path is later replaced on disk.
type checkedBaseDir struct {
	dir     *os.File
	path    string
	folders []privateFolder
}

func (b *checkedBaseDir) Close() error {
	if b == nil || b.dir == nil {
		return nil
	}
	if err := b.dir.Close(); err != nil {
		return fmt.Errorf("close base dir %s: %w", b.path, err)
	}
	return nil
}

// openCheckedBaseDir opens realBase by walking every ancestor from / without
// following symlinks and checking each directory handle against folders.
func openCheckedBaseDir(realBase string, folders []privateFolder) (*checkedBaseDir, string, error) {
	dir, why, err := openCheckedDir(realBase, folders)
	if err != nil {
		return nil, "", fmt.Errorf("open base %s: %w", realBase, err)
	}
	if why != "" {
		return nil, why, nil
	}
	return &checkedBaseDir{
		dir:     dir,
		path:    filepath.Clean(realBase),
		folders: folders,
	}, "", nil
}

// openRegular opens rel strictly beneath b without following symlinks, checking
// every path component against privateName and every opened directory handle
// against b.folders.
func (b *checkedBaseDir) openRegular(rel string) (*os.File, fs.FileInfo, string, error) {
	clean := path.Clean(filepath.ToSlash(rel))
	if clean == "" || clean == "." || clean == "/" || strings.HasPrefix(clean, "/") || clean == ".." || strings.HasPrefix(clean, "../") {
		return nil, nil, "path leaves workspace root", nil
	}
	parts := strings.Split(clean, "/")
	dir, owned, why, err := walkDirsNoFollow(b.dir, parts[:len(parts)-1], b.folders, privateName)
	if err != nil || why != "" {
		return nil, nil, why, err
	}
	if owned {
		defer dir.Close()
	}
	leaf := parts[len(parts)-1]
	if why := privateName(leaf); why != "" {
		return nil, nil, why, nil
	}
	full := filepath.Join(b.path, filepath.FromSlash(clean))
	return openLeafRegularNoFollow(dir, leaf, clean, full)
}

// openResolved opens resolved, an absolute path with no link in it, one
// folder at a time from the root. It opens each folder relative to the one
// before, without following a link, and checks the identity of the open
// folder against the private folders. It opens the file relative to the
// last folder, again without following a link. So a folder that changes
// after the checks, into a link or into a private folder, is caught by its
// handle, and the upload reads the file that the walk reached.
func openResolved(resolved string, folders []privateFolder) (*os.File, string) {
	clean := filepath.Clean(resolved)
	dir, why, err := openCheckedDir(filepath.Dir(clean), folders)
	if why != "" {
		return nil, why
	}
	if err != nil {
		return nil, "changed while the client checked it (" + err.Error() + ")"
	}
	defer dir.Close()
	leaf := filepath.Base(clean)
	f, _, why, err := openLeafRegularNoFollow(dir, leaf, resolved, resolved)
	if why != "" {
		return nil, why
	}
	if err != nil {
		return nil, "changed while the client checked it (" + err.Error() + ")"
	}
	return f, ""
}

// openCheckedDir walks resolvedDir from / using O_NOFOLLOW|O_DIRECTORY and
// verifies every directory handle along the chain against folders.
func openCheckedDir(resolvedDir string, folders []privateFolder) (*os.File, string, error) {
	clean := filepath.Clean(resolvedDir)
	if !filepath.IsAbs(clean) {
		return nil, "", fmt.Errorf("path %s is not absolute", resolvedDir)
	}
	root, err := os.Open("/")
	if err != nil {
		return nil, "", fmt.Errorf("open /: %w", err)
	}
	if why := privateHandle(root, folders); why != "" {
		_ = root.Close()
		return nil, why, nil
	}
	trimmed := strings.TrimPrefix(clean, "/")
	if trimmed == "" {
		return root, "", nil
	}
	dir, owned, why, err := walkDirsNoFollow(root, strings.Split(trimmed, "/"), folders, nil)
	_ = root.Close()
	if err != nil || why != "" {
		if owned && dir != nil {
			_ = dir.Close()
		}
		return nil, why, err
	}
	return dir, "", nil
}

// walkDirsNoFollow traverses parts relative to start without following
// symlinks, checking checkName (when non-nil) and privateHandle at each step.
// It never closes start; when owned is true, the caller owns the returned file.
func walkDirsNoFollow(start *os.File, parts []string, folders []privateFolder, checkName func(string) string) (*os.File, bool, string, error) {
	cur := start
	owned := false
	for _, name := range parts {
		if checkName != nil {
			if why := checkName(name); why != "" {
				if owned {
					_ = cur.Close()
				}
				return nil, false, why, nil
			}
		}
		fd, oerr := unix.Openat(int(cur.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if owned {
			_ = cur.Close()
		}
		if oerr != nil {
			if errors.Is(oerr, unix.ENOENT) {
				return nil, false, "", fs.ErrNotExist
			}
			if errors.Is(oerr, unix.ELOOP) || errors.Is(oerr, unix.ENOTDIR) {
				return nil, false, "changed while the client checked it (" + oerr.Error() + ")", nil
			}
			return nil, false, "", fmt.Errorf("open directory %s: %w", name, oerr)
		}
		cur = os.NewFile(uintptr(fd), name)
		owned = true
		if why := privateHandle(cur, folders); why != "" {
			_ = cur.Close()
			return nil, false, why, nil
		}
	}
	return cur, owned, "", nil
}

// openLeafRegularNoFollow opens leaf relative to dir without following
// symlinks or blocking on FIFOs, clears O_NONBLOCK, and verifies it is a
// regular file.
func openLeafRegularNoFollow(dir *os.File, leaf, label, fullPath string) (*os.File, fs.FileInfo, string, error) {
	// O_NONBLOCK: a file that became a pipe must not hang the open.
	fd, oerr := unix.Openat(int(dir.Fd()), leaf, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if oerr != nil {
		if errors.Is(oerr, unix.ENOENT) {
			return nil, nil, "", fs.ErrNotExist
		}
		if errors.Is(oerr, unix.ELOOP) {
			return nil, nil, "changed while the client checked it (symbolic link)", nil
		}
		return nil, nil, "", fmt.Errorf("open %s: %w", label, oerr)
	}
	if err := unix.SetNonblock(fd, false); err != nil {
		_ = unix.Close(fd)
		return nil, nil, "", fmt.Errorf("clear nonblock on %s: %w", label, err)
	}
	f := os.NewFile(uintptr(fd), fullPath)
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, "", fmt.Errorf("stat %s: %w", label, err)
	}
	if !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, "changed while the client checked it: it is not a regular file", nil
	}
	return f, st, "", nil
}

// privateHandle says whether an open folder is a private folder, or "".
func privateHandle(dir *os.File, folders []privateFolder) string {
	st, err := dir.Stat()
	if err != nil {
		return "could not be checked (" + err.Error() + ")"
	}
	for _, f := range folders {
		if os.SameFile(st, f.info) {
			return "is in ~/" + f.name + ", a private folder"
		}
	}
	return ""
}

// openRegularNoFollowInBase opens rel strictly beneath already-resolved
// realBase, traversing every ancestor and relative component with O_NOFOLLOW
// while checking relative components against privateName and every opened
// directory handle against folders. It returns:
//   - (f, st, "", nil) for an allowed regular file
//   - (nil, nil, "", fs.ErrNotExist) when rel or an ancestor is absent
//   - (nil, nil, why, nil) when a symlink, private name/folder or non-regular file refuses upload
//   - (nil, nil, "", err) on unexpected OS I/O or permission errors
func openRegularNoFollowInBase(realBase, rel string, folders []privateFolder) (*os.File, fs.FileInfo, string, error) {
	base, why, err := openCheckedBaseDir(realBase, folders)
	if err != nil || why != "" {
		return nil, nil, why, err
	}
	defer base.Close()
	return base.openRegular(rel)
}
