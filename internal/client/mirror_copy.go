package client

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
)

type mirrorCopyWalker struct {
	root          *os.Root
	baseDir       string
	homeDir       string
	explicitHome  bool
	maxBytes      int64
	maxEntries    int
	mirrorPrivate string

	visited       int
	entries       []localEntry
	skipped       []string
	skippedCapped bool
	leftBehind    []string
	totalBytes    int64
}

func collectMirrorCopyDir(localDir string, maxBytes int64, maxEntries int, mirrorPrivate string) ([]localEntry, int64, []string, []string, error) {
	return collectMirrorCopyDirForHome(localDir, "", false, maxBytes, maxEntries, mirrorPrivate)
}

func collectMirrorCopyDirForHome(localDir, homeDir string, explicitHome bool, maxBytes int64, maxEntries int, mirrorPrivate string) ([]localEntry, int64, []string, []string, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultCPMaxBytes
	}
	if maxEntries <= 0 {
		maxEntries = DefaultCPMaxEntries
	}
	if mirrorPrivate == "" {
		mirrorPrivate = api.MirrorPrivateSkip
	}
	root, err := os.OpenRoot(localDir)
	if err != nil {
		return nil, 0, nil, nil, fmt.Errorf("open %s: %w", CleanPath(localDir), err)
	}
	defer root.Close()

	w := &mirrorCopyWalker{
		root:          root,
		baseDir:       localDir,
		homeDir:       homeDir,
		explicitHome:  explicitHome,
		maxBytes:      maxBytes,
		maxEntries:    maxEntries,
		mirrorPrivate: mirrorPrivate,
	}
	if err := w.walk("", 0); err != nil {
		return nil, 0, nil, nil, err
	}
	return w.entries, w.totalBytes, w.skipped, api.CleanLeftOnLaptop(w.leftBehind), nil
}

func validateMirrorCopyDir(localDir string, maxBytes int64, maxEntries int, mirrorPrivate string) (int64, []string, []string, error) {
	return validateMirrorCopyDirForHome(localDir, "", false, maxBytes, maxEntries, mirrorPrivate)
}

func validateMirrorCopyDirForHome(localDir, homeDir string, explicitHome bool, maxBytes int64, maxEntries int, mirrorPrivate string) (int64, []string, []string, error) {
	_, totalBytes, skipped, leftBehind, err := collectMirrorCopyDirForHome(localDir, homeDir, explicitHome, maxBytes, maxEntries, mirrorPrivate)
	if err != nil {
		return 0, nil, nil, err
	}
	return totalBytes, skipped, leftBehind, nil
}

func (w *mirrorCopyWalker) recordVisit() error {
	w.visited++
	if w.visited > w.maxEntries {
		return &UserError{
			Msg:  fmt.Sprintf("folder holds more than %d entries", w.maxEntries),
			Hint: "Initialize a git repository with .gitignore, or start in a smaller folder.",
			Code: "cp_too_big",
			Kind: KindRefused,
		}
	}
	return nil
}

func (w *mirrorCopyWalker) addSkipped(note string) {
	if len(w.skipped) < defaultMaxSkippedEntries {
		w.skipped = append(w.skipped, note)
		return
	}
	if !w.skippedCapped {
		w.skippedCapped = true
		w.skipped = append(w.skipped, "... (additional skipped entries omitted)")
	}
}

func (w *mirrorCopyWalker) addLeftBehind(rel string) {
	if len(w.leftBehind) < defaultMaxSkippedEntries {
		w.leftBehind = append(w.leftBehind, rel)
	}
}

func (w *mirrorCopyWalker) walk(rel string, depth int) error {
	if depth > defaultWalkMaxDepth {
		return &UserError{
			Msg:  fmt.Sprintf("folder exceeds maximum nesting depth (%d)", defaultWalkMaxDepth),
			Hint: "Initialize a git repository with .gitignore, or start in a smaller folder.",
			Code: "cp_too_big",
			Kind: KindRefused,
		}
	}
	dir := "."
	if rel != "" {
		dir = rel
	}
	return forEachRootDirEntryIn(w.root, dir, "list", func(d fs.DirEntry) error {
		if err := w.recordVisit(); err != nil {
			return err
		}
		name := d.Name()
		if strings.EqualFold(name, ".git") {
			w.addSkipped(name + " (unborn git metadata)")
			return nil
		}
		child := name
		if rel != "" {
			child = rel + "/" + name
		}
		fi, err := w.root.Lstat(child)
		if err != nil {
			return fmt.Errorf("stat %s: %w", child, err)
		}
		fullLocal := filepath.Join(w.baseDir, filepath.FromSlash(child))
		if why := checkMirrorEntrySensitiveInHome(fullLocal, child, fi, w.homeDir, w.explicitHome); why != "" {
			if w.mirrorPrivate == api.MirrorPrivateRefuse {
				return &UserError{
					Msg:  fmt.Sprintf("refused to mirror %s: %s", CleanPath(fullLocal), why),
					Hint: "Remove private files before starting the session, pass secrets through [secrets], or set [sandbox] mirror_private = \"skip\".",
					Code: "copy_sensitive",
					Kind: KindRefused,
				}
			}
			w.addLeftBehind(child)
			return nil
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			w.addSkipped(child + " (symbolic link)")
			return nil
		}
		if !fi.IsDir() && !fi.Mode().IsRegular() {
			w.addSkipped(child + " (special file)")
			return nil
		}
		if fi.IsDir() {
			w.entries = append(w.entries, localEntry{rootRel: child, remoteRel: child, isDir: true})
			return w.walk(child, depth+1)
		}
		w.totalBytes += fi.Size()
		if w.totalBytes > w.maxBytes {
			return &UserError{
				Msg:  fmt.Sprintf("folder holds %s, above sandbox.cp_max (%s)", formatCopySize(w.totalBytes), formatCopySize(w.maxBytes)),
				Hint: "Raise [sandbox] cp_max in config.toml, or initialize git with .gitignore.",
				Code: "cp_too_big",
				Kind: KindRefused,
			}
		}
		w.entries = append(w.entries, localEntry{rootRel: child, remoteRel: child, isDir: false, size: fi.Size()})
		return nil
	})
}
