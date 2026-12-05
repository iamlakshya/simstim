package client

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"

	"github.com/pkg/sftp"
)

type localEntry struct {
	rootRel   string
	remoteRel string
	isDir     bool
	size      int64
}

// CopyToSFTP copies localSrc (a file or directory) from the laptop into
// remoteDst via sc. It reads strictly through os.Root, skips symlinks/special
// files, refuses sensitive laptop paths (paste guard rules), and enforces caps.
func CopyToSFTP(sc *sftp.Client, localSrc, remoteDst string, opt CopyOptions) (CopyResult, error) {
	opt = opt.withDefaults()
	root, realBase, topName, st, err := openLocalSource(localSrc)
	if err != nil {
		return CopyResult{}, err
	}
	defer root.Close()

	entries, skipped, err := collectLocalEntries(root, realBase, topName, localSrc, st, opt)
	if err != nil {
		return CopyResult{}, err
	}
	dstBase, wd, err := resolveRemotePath(sc, remoteDst, opt, false)
	if err != nil {
		return CopyResult{}, err
	}
	// Use Lstat so a planted symlink pointing to a directory outside the
	// allowed guest folders is never followed as a target directory.
	if dstSt, lerr := sc.Lstat(dstBase); lerr == nil && dstSt.Mode()&fs.ModeSymlink == 0 && dstSt.IsDir() {
		dstBase = path.Join(dstBase, topName)
	}
	// Verify no ancestor directory inside the allowed guest folders is a symlink
	// before creating directories or writing files. When copying a directory,
	// also refuse a symlink at dstBase itself.
	checkPath := path.Dir(dstBase)
	if st.IsDir() {
		checkPath = dstBase
	}
	if err := checkNoRemoteSymlinkAncestors(sc, checkPath, wd, opt, false); err != nil {
		return CopyResult{}, err
	}
	if !opt.Force {
		if err := checkRemoteTargetsMissing(sc, dstBase, entries); err != nil {
			return CopyResult{}, err
		}
	}
	copiedFiles, copiedBytes, err := uploadLocalEntries(sc, realBase, dstBase, wd, st.IsDir(), entries, opt)
	if err != nil {
		return CopyResult{}, err
	}
	return CopyResult{Files: copiedFiles, Bytes: copiedBytes, Skipped: skipped}, nil
}

func openLocalSource(localSrc string) (*os.Root, string, string, fs.FileInfo, error) {
	if why := CheckSensitiveLocalPath(localSrc); why != "" {
		return nil, "", "", nil, &UserError{
			Msg:  fmt.Sprintf("refused to copy %s: %s", CleanPath(localSrc), why),
			Hint: "Pass credentials via secrets instead of copying private files.",
			Code: "copy_sensitive",
			Kind: KindRefused,
		}
	}
	abs, err := filepath.Abs(localSrc)
	if err != nil {
		return nil, "", "", nil, fmt.Errorf("resolve %s: %w", localSrc, err)
	}
	st, err := os.Lstat(abs)
	if err != nil {
		return nil, "", "", nil, &UserError{
			Msg:  fmt.Sprintf("cannot find %s: %v", CleanPath(localSrc), err),
			Hint: "Check the local file path and try again.",
			Code: "cp_not_found",
			Kind: KindNotFound,
		}
	}
	if st.Mode()&fs.ModeSymlink != 0 {
		return nil, "", "", nil, &UserError{
			Msg:  CleanPath(localSrc) + " is a symbolic link; cp copies regular files and folders only",
			Hint: "Copy the target file directly.",
			Code: "cp_path",
			Kind: KindRefused,
		}
	}
	realBase, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return nil, "", "", nil, fmt.Errorf("resolve %s: %w", filepath.Dir(abs), err)
	}
	root, err := os.OpenRoot(realBase)
	if err != nil {
		return nil, "", "", nil, fmt.Errorf("open %s: %w", realBase, err)
	}
	return root, realBase, filepath.Base(abs), st, nil
}

func collectLocalEntries(root *os.Root, baseDir, topName, localSrc string, st fs.FileInfo, opt CopyOptions) ([]localEntry, []string, error) {
	if !st.IsDir() {
		if !st.Mode().IsRegular() {
			return nil, nil, &UserError{
				Msg:  CleanPath(localSrc) + " is not a regular file or folder",
				Hint: "Copy a regular file or folder.",
				Code: "cp_path",
				Kind: KindRefused,
			}
		}
		if st.Size() > opt.MaxBytes {
			return nil, nil, copyTooBigError(st.Size(), opt.MaxBytes)
		}
		return []localEntry{{rootRel: topName, remoteRel: "", isDir: false, size: st.Size()}}, nil, nil
	}
	var entries []localEntry
	var skipped []string
	var totalBytes int64
	budget := newWalkBudget(
		opt.MaxEntries,
		fmt.Sprintf("the copy holds more than %d entries", opt.MaxEntries),
		"Copy a smaller folder.",
		"the local folder",
	)
	if err := walkLocalDir(root, baseDir, topName, "", 0, opt, budget, &entries, &skipped, &totalBytes); err != nil {
		return nil, nil, err
	}
	return entries, skipped, nil
}

func walkLocalDir(root *os.Root, baseDir, rootRel, remoteRel string, depth int, opt CopyOptions, budget *walkBudget, entries *[]localEntry, skipped *[]string, totalBytes *int64) error {
	if err := budget.checkDepth(depth); err != nil {
		return err
	}
	return forEachRootDirEntryIn(root, rootRel, "list", func(d fs.DirEntry) error {
		if err := budget.visit(1); err != nil {
			return err
		}
		childRoot := rootRel + "/" + d.Name()
		childRemote := d.Name()
		if remoteRel != "" {
			childRemote = remoteRel + "/" + d.Name()
		}
		fullLocal := filepath.Join(baseDir, filepath.FromSlash(childRoot))
		fi, err := root.Lstat(childRoot)
		if err != nil {
			return fmt.Errorf("stat %s: %w", childRoot, err)
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			budget.addSkipped(skipped, childRemote+" (symbolic link)")
			return nil
		}
		if !fi.IsDir() && !fi.Mode().IsRegular() {
			budget.addSkipped(skipped, childRemote+" (special file)")
			return nil
		}
		if why := CheckSensitiveLocalPath(fullLocal); why != "" {
			return &UserError{
				Msg:  fmt.Sprintf("refused to copy %s: %s", CleanPath(fullLocal), why),
				Hint: "Remove private files before copying the folder.",
				Code: "copy_sensitive",
				Kind: KindRefused,
			}
		}
		if len(*entries)+1 > opt.MaxEntries {
			return budget.tooBigError()
		}
		if fi.IsDir() {
			*entries = append(*entries, localEntry{rootRel: childRoot, remoteRel: childRemote, isDir: true})
			return walkLocalDir(root, baseDir, childRoot, childRemote, depth+1, opt, budget, entries, skipped, totalBytes)
		}
		*totalBytes += fi.Size()
		if *totalBytes > opt.MaxBytes {
			return copyTooBigError(*totalBytes, opt.MaxBytes)
		}
		*entries = append(*entries, localEntry{rootRel: childRoot, remoteRel: childRemote, isDir: false, size: fi.Size()})
		return nil
	})
}

func checkRemoteTargetsMissing(sc *sftp.Client, dstBase string, entries []localEntry) error {
	for _, e := range entries {
		if e.isDir {
			continue
		}
		target := remoteTargetPath(dstBase, e.remoteRel)
		if _, err := sc.Lstat(target); err == nil {
			return &UserError{
				Msg:  CleanPath(target) + " already exists in the session",
				Hint: "Pass -f to replace existing files.",
				Code: "cp_exists",
			}
		}
	}
	return nil
}

func uploadLocalEntries(sc *sftp.Client, realBase, dstBase, wd string, isDir bool, entries []localEntry, opt CopyOptions) (int, int64, error) {
	folders, err := privateFolderInfos()
	if err != nil {
		return 0, 0, fmt.Errorf("check private folders: %w", err)
	}
	if isDir {
		if err := sc.MkdirAll(dstBase); err != nil {
			return 0, 0, fmt.Errorf("create %s in session: %w", dstBase, err)
		}
	}
	var copiedBytes int64
	copiedFiles := 0
	for _, e := range entries {
		target := remoteTargetPath(dstBase, e.remoteRel)
		if e.isDir {
			if err := checkNoRemoteSymlinkAncestors(sc, target, wd, opt, false); err != nil {
				return copiedFiles, copiedBytes, err
			}
			if err := sc.MkdirAll(target); err != nil {
				return copiedFiles, copiedBytes, fmt.Errorf("create %s in session: %w", target, err)
			}
			continue
		}
		if err := checkNoRemoteSymlinkAncestors(sc, path.Dir(target), wd, opt, false); err != nil {
			return copiedFiles, copiedBytes, err
		}
		if err := sc.MkdirAll(path.Dir(target)); err != nil {
			return copiedFiles, copiedBytes, fmt.Errorf("create parent of %s in session: %w", target, err)
		}
		in, _, why, err := openRegularNoFollowInBase(realBase, e.rootRel, folders)
		if err != nil {
			return copiedFiles, copiedBytes, fmt.Errorf("open %s: %w", e.rootRel, err)
		}
		if why != "" {
			return copiedFiles, copiedBytes, &UserError{
				Msg:  fmt.Sprintf("refused to copy %s: %s", CleanPath(e.rootRel), why),
				Hint: "Copy regular files without symbolic links or private paths.",
				Code: "copy_sensitive",
				Kind: KindRefused,
			}
		}
		n, werr := writeRemoteFile(sc, target, in, opt.MaxBytes-copiedBytes, opt.Force)
		_ = in.Close()
		if werr != nil {
			if errors.Is(werr, errCopyTooBig) {
				return copiedFiles, copiedBytes + n, copyTooBigError(copiedBytes+n, opt.MaxBytes)
			}
			return copiedFiles, copiedBytes, werr
		}
		copiedBytes += n
		copiedFiles++
	}
	return copiedFiles, copiedBytes, nil
}

func remoteTargetPath(dstBase, rel string) string {
	if rel == "" {
		return dstBase
	}
	return path.Join(dstBase, rel)
}

func writeRemoteFile(sc *sftp.Client, target string, src io.Reader, limit int64, force bool) (int64, error) {
	if !force {
		return writeRemoteFileExclusive(sc, target, src, limit)
	}
	return writeRemoteFileAtomic(sc, target, src, limit)
}

func writeRemoteFileExclusive(sc *sftp.Client, target string, src io.Reader, limit int64) (int64, error) {
	f, err := sc.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return 0, &UserError{
				Msg:  CleanPath(target) + " already exists in the session",
				Hint: "Pass -f to replace existing files.",
				Code: "cp_exists",
			}
		}
		return 0, fmt.Errorf("create %s in session: %w", target, err)
	}
	return copyAndCloseRemote(sc, target, f, src, limit)
}

func writeRemoteFileAtomic(sc *sftp.Client, target string, src io.Reader, limit int64) (int64, error) {
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmp := path.Join(path.Dir(target), ".cp-tmp-"+hex.EncodeToString(rnd[:]))
	f, err := sc.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return 0, fmt.Errorf("create temp file for %s in session: %w", target, err)
	}
	n, err := copyAndCloseRemote(sc, tmp, f, src, limit)
	if err != nil {
		return n, err
	}
	if err := sc.PosixRename(tmp, target); err != nil {
		_ = sc.Remove(tmp)
		return n, fmt.Errorf("replace %s in session: %w", target, err)
	}
	return n, nil
}

func copyAndCloseRemote(sc *sftp.Client, pathToRemove string, dst *sftp.File, src io.Reader, limit int64) (int64, error) {
	n, err := io.Copy(dst, io.LimitReader(src, limit+1))
	cerr := dst.Close()
	if n > limit {
		_ = sc.Remove(pathToRemove)
		return n, errCopyTooBig
	}
	if err != nil {
		_ = sc.Remove(pathToRemove)
		return n, fmt.Errorf("write %s in session: %w", pathToRemove, err)
	}
	if cerr != nil {
		_ = sc.Remove(pathToRemove)
		return n, fmt.Errorf("close %s in session: %w", pathToRemove, cerr)
	}
	return n, nil
}
