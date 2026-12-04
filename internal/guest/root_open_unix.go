//go:build unix

package guest

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// pinnedDir holds an open O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC directory file
// descriptor so subsequent mkdirat, fchown, fstatat, openat, unlinkat and
// renameat calls operate strictly on the verified directory inode without
// reopening paths or following symlinks.
type pinnedDir struct {
	fd int
}

func (d *pinnedDir) Close() error {
	if d == nil || d.fd < 0 {
		return nil
	}
	fd := d.fd
	d.fd = -1
	if err := unix.Close(fd); err != nil {
		return fmt.Errorf("close pinned dir: %w", err)
	}
	return nil
}

func (d *pinnedDir) chown(uid, gid int, rel string) error {
	if currentEUID() != 0 {
		return nil
	}
	for {
		err := unix.Fchown(d.fd, uid, gid)
		if err == nil {
			return nil
		}
		if !errors.Is(err, unix.EINTR) {
			return fmt.Errorf("chown dir %s: %w", rel, err)
		}
	}
}

func (d *pinnedDir) openRegularNoFollow(rel string) (*os.File, fs.FileInfo, error) {
	return openRegularAtNoFollow(d.fd, rel)
}

func (d *pinnedDir) ensureLeafAbsentOrRegular(name string) error {
	if err := validateCleanLeafName(name); err != nil {
		return err
	}
	var st unix.Stat_t
	for {
		err := unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil {
			break
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return &os.PathError{Op: "lstat", Path: name, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("%s: %w", name, errNotRegularFile)
	}
	return nil
}

func (d *pinnedDir) writeAtomicFileForAgent(name string, data []byte, perm fs.FileMode, chownAgent bool) error {
	if err := validateCleanLeafName(name); err != nil {
		return err
	}
	tmpName, f, err := d.createTempFile("."+name+".tmp-", unix.O_WRONLY, perm)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = unlinkatNoEINTR(d.fd, tmpName)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write %s: %w", tmpName, err)
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod %s: %w", tmpName, err)
	}
	if chownAgent {
		if err := chownOpenFileForAgentHook(f); err != nil {
			_ = f.Close()
			return fmt.Errorf("chown %s: %w", tmpName, err)
		}
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", tmpName, err)
	}
	if err := renameatNoEINTR(d.fd, tmpName, d.fd, name); err != nil {
		return fmt.Errorf("install %s: %w", name, err)
	}
	cleanup = false
	return nil
}

func (d *pinnedDir) createTempFile(prefix string, flag int, perm fs.FileMode) (string, *os.File, error) {
	mode := uint32(perm.Perm())
	for range 8 {
		suffix, err := randomTempSuffix()
		if err != nil {
			return "", nil, err
		}
		tmpName := prefix + suffix
		fd, err := openatModeNoEINTR(d.fd, tmpName, tmpName, flag|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, mode)
		if err == nil {
			if fd < 0 {
				return "", nil, fmt.Errorf("invalid fd %d for %s", fd, tmpName)
			}
			f := os.NewFile(uintptr(fd), tmpName)
			if f == nil {
				_ = unix.Close(fd)
				return "", nil, fmt.Errorf("wrap fd for %s", tmpName)
			}
			return tmpName, f, nil
		}
		if !errors.Is(err, unix.EEXIST) {
			return "", nil, fmt.Errorf("create temp file %s: %w", tmpName, err)
		}
	}
	return "", nil, os.ErrExist
}

// mkdirAllNoFollow creates absDir segment by segment from an anchored
// O_DIRECTORY|O_NOFOLLOW descriptor without following symlinks and returns a
// pinnedDir referencing absDir directly (never reopening by path).
func mkdirAllNoFollow(anchorHint, absDir string, perm fs.FileMode, onDir func(dir *pinnedDir, segRel string, created bool) error) (*pinnedDir, error) {
	anchorFD, rel, err := openAnchorDirFDNoFollow(anchorHint, absDir)
	if err != nil {
		return nil, err
	}
	if rel == "" {
		return &pinnedDir{fd: anchorFD}, nil
	}
	leafFD, err := mkdirAllFromFD(anchorFD, rel, perm, onDir)
	_ = unix.Close(anchorFD)
	if err != nil {
		return nil, err
	}
	return &pinnedDir{fd: leafFD}, nil
}

// openExistingDirNoFollow opens an existing directory at absDir by walking
// every segment from its anchor with O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC and
// returning the pinned directory descriptor directly.
func openExistingDirNoFollow(anchorHint, absDir string) (*pinnedDir, error) {
	anchorFD, rel, err := openAnchorDirFDNoFollow(anchorHint, absDir)
	if err != nil {
		return nil, err
	}
	if rel == "" {
		return &pinnedDir{fd: anchorFD}, nil
	}
	leafFD, err := openExistingRelDirFromFD(anchorFD, rel)
	_ = unix.Close(anchorFD)
	if err != nil {
		return nil, err
	}
	return &pinnedDir{fd: leafFD}, nil
}

func openAnchorDirFDNoFollow(anchorHint, absDir string) (int, string, error) {
	cleanDir := filepath.Clean(absDir)
	if anchorHint != "" {
		cleanHint := filepath.Clean(anchorHint)
		if cleanDir == cleanHint {
			fd, err := openDirPathNoFollowFD(cleanHint)
			if err != nil {
				return -1, "", fmt.Errorf("open anchor %s: %w", cleanHint, err)
			}
			return fd, "", nil
		}
		if rest, ok := strings.CutPrefix(cleanDir, cleanHint+string(filepath.Separator)); ok {
			fd, err := openDirPathNoFollowFD(cleanHint)
			if err != nil {
				return -1, "", fmt.Errorf("open anchor %s: %w", cleanHint, err)
			}
			return fd, filepath.ToSlash(rest), nil
		}
	}
	if cleanDir == "/work" || strings.HasPrefix(cleanDir, "/work/") {
		fd, err := openDirPathNoFollowFD("/work")
		if err == nil {
			rel := strings.TrimPrefix(filepath.ToSlash(strings.TrimPrefix(cleanDir, "/work")), "/")
			return fd, rel, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return -1, "", fmt.Errorf("open anchor /work: %w", err)
		}
	}
	walkDir := normalizeSystemWalkPath(cleanDir)
	rootFD, err := openDirNoEINTR("/")
	if err != nil {
		return -1, "", fmt.Errorf("open root /: %w", err)
	}
	return rootFD, strings.TrimPrefix(filepath.ToSlash(walkDir), "/"), nil
}

func openDirPathNoFollowFD(absDir string) (int, error) {
	walkDir := normalizeSystemWalkPath(absDir)
	if !filepath.IsAbs(walkDir) {
		return openDirNoEINTR(walkDir)
	}
	rootFD, err := openDirNoEINTR("/")
	if err != nil {
		return -1, err
	}
	rel := strings.TrimPrefix(filepath.ToSlash(walkDir), "/")
	if rel == "" {
		return rootFD, nil
	}
	leafFD, err := openExistingRelDirFromFD(rootFD, rel)
	_ = unix.Close(rootFD)
	return leafFD, err
}

func openExistingRelDirFromFD(startFD int, rel string) (int, error) {
	parts, err := splitCleanRelParts(rel)
	if err != nil {
		return -1, err
	}
	curFD := startFD
	ownsCur := false
	closeCur := func() {
		if ownsCur && curFD >= 0 {
			_ = unix.Close(curFD)
			curFD = -1
			ownsCur = false
		}
	}
	var fullRel string
	for _, seg := range parts {
		if fullRel == "" {
			fullRel = seg
		} else {
			fullRel += "/" + seg
		}
		nextFD, openErr := openatUnixNoEINTR(curFD, seg, fullRel, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC)
		closeCur()
		if openErr != nil {
			if errors.Is(openErr, unix.ELOOP) || errors.Is(openErr, unix.ENOTDIR) {
				return -1, fmt.Errorf("%s is not a directory: %w", fullRel, openErr)
			}
			return -1, openErr
		}
		curFD = nextFD
		ownsCur = true
	}
	return curFD, nil
}

func mkdirAllFromFD(startFD int, rel string, perm fs.FileMode, onDir func(dir *pinnedDir, segRel string, created bool) error) (int, error) {
	parts, err := splitCleanRelParts(rel)
	if err != nil {
		return -1, err
	}
	curFD := startFD
	ownsCur := false
	closeCur := func() {
		if ownsCur && curFD >= 0 {
			_ = unix.Close(curFD)
			curFD = -1
			ownsCur = false
		}
	}
	var fullRel string
	for _, seg := range parts {
		if fullRel == "" {
			fullRel = seg
		} else {
			fullRel += "/" + seg
		}
		nextFD, stepErr := ensureDirSegmentAtFD(curFD, seg, fullRel, perm, onDir)
		closeCur()
		if stepErr != nil {
			return -1, stepErr
		}
		curFD = nextFD
		ownsCur = true
	}
	return curFD, nil
}

func ensureDirSegmentAtFD(parentFD int, seg, fullRel string, perm fs.FileMode, onDir func(dir *pinnedDir, segRel string, created bool) error) (int, error) {
	// Try opening an existing non-symlink directory first so read-only ancestor
	// filesystems (such as microVM erofs / or macOS sealed /) succeed without
	// invoking mkdirat on existing directories.
	childFD, err := openatUnixNoEINTR(parentFD, seg, fullRel, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC)
	created := false
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return -1, fmt.Errorf("%s is not a directory", fullRel)
		}
		if !errors.Is(err, unix.ENOENT) {
			return -1, fmt.Errorf("open dir %s: %w", fullRel, err)
		}
		if merr := mkdiratNoEINTR(parentFD, seg, uint32(perm.Perm())); merr == nil {
			created = true
		} else if !errors.Is(merr, unix.EEXIST) {
			return -1, fmt.Errorf("mkdir %s: %w", fullRel, merr)
		}
		childFD, err = openatUnixNoEINTR(parentFD, seg, fullRel, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC)
		if err != nil {
			if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
				return -1, fmt.Errorf("%s is not a directory", fullRel)
			}
			return -1, fmt.Errorf("open dir %s: %w", fullRel, err)
		}
	}
	if onDir != nil {
		if herr := onDir(&pinnedDir{fd: childFD}, fullRel, created); herr != nil {
			_ = unix.Close(childFD)
			return -1, herr
		}
	}
	return childFD, nil
}

// openRootRegularNoFollow opens rel inside root by walking every path segment
// from root's pinned directory descriptor using openat(..., O_NOFOLLOW|O_CLOEXEC)
// with EINTR retry, opens the leaf with O_NONBLOCK to avoid FIFO hangs, verifies
// on the open descriptor that it is a regular file, and clears O_NONBLOCK before
// returning.
func openRootRegularNoFollow(root *os.Root, rel string) (*os.File, fs.FileInfo, error) {
	dirF, err := root.Open(".")
	if err != nil {
		return nil, nil, fmt.Errorf("open root dir: %w", err)
	}
	defer func() { _ = dirF.Close() }()
	return openRegularAtNoFollow(int(dirF.Fd()), rel)
}

func openRegularAtNoFollow(startFD int, rel string) (*os.File, fs.FileInfo, error) {
	parts, err := splitCleanRelParts(rel)
	if err != nil {
		return nil, nil, err
	}
	curFD := startFD
	ownsCur := false
	closeCur := func() {
		if ownsCur && curFD >= 0 {
			_ = unix.Close(curFD)
			curFD = -1
			ownsCur = false
		}
	}
	for _, seg := range parts[:len(parts)-1] {
		nextFD, openErr := openatUnixNoEINTR(curFD, seg, rel, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC)
		closeCur()
		if openErr != nil {
			return nil, nil, openErr
		}
		curFD = nextFD
		ownsCur = true
	}
	leaf := parts[len(parts)-1]
	fd, err := openatUnixNoEINTR(curFD, leaf, rel, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC)
	closeCur()
	if err != nil {
		return nil, nil, err
	}
	if fd < 0 {
		return nil, nil, fmt.Errorf("invalid fd %d for %s", fd, rel)
	}
	f := os.NewFile(uintptr(fd), rel)
	if f == nil {
		_ = unix.Close(fd)
		return nil, nil, fmt.Errorf("wrap fd for %s", rel)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("stat %s: %w", rel, err)
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%s: %w", rel, errNotRegularFile)
	}
	if err := unix.SetNonblock(int(f.Fd()), false); err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("clear O_NONBLOCK on %s: %w", rel, err)
	}
	return f, fi, nil
}

func openDirNoEINTR(dirPath string) (int, error) {
	for {
		fd, err := unix.Open(dirPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err == nil {
			return fd, nil
		}
		if !errors.Is(err, unix.EINTR) {
			return -1, &os.PathError{Op: "open", Path: dirPath, Err: err}
		}
	}
}

func openatUnixNoEINTR(dirFD int, name, relPath string, flags int) (int, error) {
	return openatModeNoEINTR(dirFD, name, relPath, flags, 0)
}

func openatModeNoEINTR(dirFD int, name, relPath string, flags int, mode uint32) (int, error) {
	for {
		fd, err := unix.Openat(dirFD, name, flags, mode)
		if err == nil {
			return fd, nil
		}
		if !errors.Is(err, unix.EINTR) {
			return -1, &os.PathError{Op: "open", Path: relPath, Err: err}
		}
	}
}

func mkdiratNoEINTR(dirFD int, name string, mode uint32) error {
	for {
		err := unix.Mkdirat(dirFD, name, mode)
		if err == nil {
			return nil
		}
		if !errors.Is(err, unix.EINTR) {
			return fmt.Errorf("mkdirat %s: %w", name, err)
		}
	}
}

func unlinkatNoEINTR(dirFD int, name string) error {
	for {
		err := unix.Unlinkat(dirFD, name, 0)
		if err == nil {
			return nil
		}
		if !errors.Is(err, unix.EINTR) {
			return fmt.Errorf("unlinkat %s: %w", name, err)
		}
	}
}

func renameatNoEINTR(oldDirFD int, oldName string, newDirFD int, newName string) error {
	for {
		err := unix.Renameat(oldDirFD, oldName, newDirFD, newName)
		if err == nil {
			return nil
		}
		if !errors.Is(err, unix.EINTR) {
			return fmt.Errorf("renameat %s -> %s: %w", oldName, newName, err)
		}
	}
}
