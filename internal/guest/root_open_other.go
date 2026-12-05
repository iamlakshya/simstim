//go:build !unix

package guest

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

type pinnedDir struct {
	root *os.Root
}

func (d *pinnedDir) Close() error {
	if d == nil || d.root == nil {
		return nil
	}
	if err := d.root.Close(); err != nil {
		return fmt.Errorf("close pinned dir: %w", err)
	}
	return nil
}

func (d *pinnedDir) chown(_, _ int, _ string) error { return nil }

func (d *pinnedDir) openRegularNoFollow(rel string) (*os.File, fs.FileInfo, error) {
	return openRootRegularNoFollow(d.root, rel)
}

func (d *pinnedDir) ensureLeafAbsentOrRegular(name string) error {
	if err := validateCleanLeafName(name); err != nil {
		return err
	}
	fi, err := d.root.Lstat(name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("lstat %s: %w", name, err)
	}
	if fi.Mode()&fs.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return fmt.Errorf("%s: %w", name, errNotRegularFile)
	}
	return nil
}

func (d *pinnedDir) writeAtomicFileForAgent(name string, data []byte, perm fs.FileMode, chownAgent bool) error {
	if err := validateCleanLeafName(name); err != nil {
		return err
	}
	return writeAtomicRootFileForAgent(d.root, name, data, perm, chownAgent)
}

func mkdirAllInRoot(root *os.Root, rel string, perm fs.FileMode, onDir func(dir *pinnedDir, segRel string, created bool) error) error {
	if rel == "" || rel == "." {
		return nil
	}
	parts, err := splitCleanRelParts(rel)
	if err != nil {
		return err
	}
	curRoot := root
	ownsCur := false
	closeCur := func() {
		if ownsCur && curRoot != nil {
			_ = curRoot.Close()
			curRoot = nil
			ownsCur = false
		}
	}
	defer closeCur()
	var fullRel string
	for _, seg := range parts {
		if fullRel == "" {
			fullRel = seg
		} else {
			fullRel += "/" + seg
		}
		created := false
		if err := curRoot.Mkdir(seg, perm); err == nil {
			created = true
		} else if !errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("mkdir %s: %w", fullRel, err)
		}
		fi, lerr := curRoot.Lstat(seg)
		if lerr != nil {
			return fmt.Errorf("stat dir %s: %w", fullRel, lerr)
		}
		if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("%s is not a directory", fullRel)
		}
		nextRoot, oerr := curRoot.OpenRoot(seg)
		closeCur()
		if oerr != nil {
			return fmt.Errorf("open dir %s: %w", fullRel, oerr)
		}
		curRoot = nextRoot
		ownsCur = true
		if onDir != nil {
			if herr := onDir(&pinnedDir{root: curRoot}, fullRel, created); herr != nil {
				return herr
			}
		}
	}
	return nil
}

func mkdirAllNoFollow(anchorHint, absDir string, perm fs.FileMode, onDir func(dir *pinnedDir, segRel string, created bool) error) (*pinnedDir, error) {
	anchorRoot, rel, err := openAnchorRootNonUnix(anchorHint, absDir)
	if err != nil {
		return nil, err
	}
	if rel == "" {
		return &pinnedDir{root: anchorRoot}, nil
	}
	if err := mkdirAllInRoot(anchorRoot, rel, perm, onDir); err != nil {
		_ = anchorRoot.Close()
		return nil, err
	}
	dirRoot, err := anchorRoot.OpenRoot(rel)
	_ = anchorRoot.Close()
	if err != nil {
		return nil, fmt.Errorf("open dir %s: %w", absDir, err)
	}
	return &pinnedDir{root: dirRoot}, nil
}

func openExistingDirNoFollow(anchorHint, absDir string) (*pinnedDir, error) {
	anchorRoot, rel, err := openAnchorRootNonUnix(anchorHint, absDir)
	if err != nil {
		return nil, err
	}
	if rel == "" {
		return &pinnedDir{root: anchorRoot}, nil
	}
	parts, err := splitCleanRelParts(rel)
	if err != nil {
		_ = anchorRoot.Close()
		return nil, err
	}
	curRoot := anchorRoot
	var fullRel string
	for _, seg := range parts {
		if fullRel == "" {
			fullRel = seg
		} else {
			fullRel += "/" + seg
		}
		fi, lerr := curRoot.Lstat(seg)
		if lerr != nil {
			_ = curRoot.Close()
			return nil, fmt.Errorf("stat dir %s: %w", fullRel, lerr)
		}
		if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
			_ = curRoot.Close()
			return nil, fmt.Errorf("%s is not a directory", fullRel)
		}
		nextRoot, oerr := curRoot.OpenRoot(seg)
		_ = curRoot.Close()
		if oerr != nil {
			return nil, fmt.Errorf("open dir %s: %w", fullRel, oerr)
		}
		curRoot = nextRoot
	}
	return &pinnedDir{root: curRoot}, nil
}

func openAnchorRootNonUnix(anchorHint, absDir string) (*os.Root, string, error) {
	cleanDir := filepath.Clean(absDir)
	if anchorHint != "" {
		cleanHint := filepath.Clean(anchorHint)
		if cleanDir == cleanHint {
			root, err := os.OpenRoot(cleanHint)
			if err != nil {
				return nil, "", fmt.Errorf("open anchor %s: %w", cleanHint, err)
			}
			return root, "", nil
		}
		if rest, ok := strings.CutPrefix(cleanDir, cleanHint+string(filepath.Separator)); ok {
			root, err := os.OpenRoot(cleanHint)
			if err != nil {
				return nil, "", fmt.Errorf("open anchor %s: %w", cleanHint, err)
			}
			return root, filepath.ToSlash(rest), nil
		}
	}
	root, err := os.OpenRoot(filepath.VolumeName(cleanDir) + string(filepath.Separator))
	if err != nil {
		return nil, "", fmt.Errorf("open root: %w", err)
	}
	rel := strings.TrimPrefix(filepath.ToSlash(strings.TrimPrefix(cleanDir, filepath.VolumeName(cleanDir))), "/")
	return root, rel, nil
}

func openRootRegularNoFollow(root *os.Root, rel string) (*os.File, fs.FileInfo, error) {
	parts, err := splitCleanRelParts(rel)
	if err != nil {
		return nil, nil, err
	}
	cur := ""
	for _, part := range parts[:len(parts)-1] {
		if cur == "" {
			cur = part
		} else {
			cur += "/" + part
		}
		fi, lerr := root.Lstat(cur)
		if lerr != nil {
			return nil, nil, fmt.Errorf("stat parent %s: %w", cur, lerr)
		}
		if !fi.IsDir() {
			return nil, nil, fmt.Errorf("parent %s is not a directory", cur)
		}
	}
	lfi, err := root.Lstat(rel)
	if err != nil {
		return nil, nil, fmt.Errorf("stat %s: %w", rel, err)
	}
	if !lfi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%s: %w", rel, errNotRegularFile)
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, nil, fmt.Errorf("open %s: %w", rel, err)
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
	return f, fi, nil
}
