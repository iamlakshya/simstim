package host

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
)

// ApplyCopyIn places staged copy-in files into an existing session (used on
// attach after a boot-time restore when CopiesPending is true, spec 17.3).
func ApplyCopyIn(a api.CopyApplyArgs) error {
	if err := CheckCaller(); err != nil {
		return err
	}
	if !validID(a.ID) {
		return UserError("not_found", "no session "+a.ID, "List sessions to find its ID.")
	}
	unlock, err := lockSession(a.ID)
	if err != nil {
		return err
	}
	defer unlock()

	m, err := LoadManifest(a.ID)
	if err != nil {
		return UserError("not_found", "no session "+a.ID, "List sessions to find its ID.")
	}
	stageDir := paths.StageDir(a.ID)
	defer os.RemoveAll(stageDir)

	if len(a.CopyFiles) > 0 {
		if err := applyStagedCopies(m, stageDir, a.CopyFiles); err != nil {
			return err
		}
		m.CopiesPending = false
	} else if len(m.CopyIn) == 0 {
		m.CopiesPending = false
	}
	return m.Save()
}

func isSandboxedWall(m *Manifest) bool {
	return m != nil && m.Wall != nil && (m.Wall.Driver == "process" || m.Wall.Driver == "gvisor")
}

func appendUnique(list []string, v string) []string {
	if v == "" || v == "." || slices.Contains(list, v) {
		return list
	}
	return append(list, v)
}

func applyStagedCopies(m *Manifest, stageDir string, files []api.CopyInFile) error {
	stageRoot, err := os.OpenRoot(stageDir)
	if err != nil {
		return UserError("upload", "staged copy-in files are missing", "Run the command again.")
	}
	defer stageRoot.Close()

	for _, f := range files {
		rel, err := cleanStageRel(f.StageRel)
		if err != nil {
			return err
		}
		baseDir, dstRel, err := resolveCopyTargetRoot(m, f.GuestPath)
		if err != nil {
			return err
		}
		preserveInode := func(relPath, guest string) bool {
			hostPath := baseDir
			if relPath != "" && relPath != "." {
				hostPath = filepath.Join(baseDir, filepath.FromSlash(relPath))
			}
			return isBoundSingleFileExtraRW(m, hostPath, path.Clean(guest))
		}
		if err := placeFromStage(stageRoot, rel, baseDir, dstRel, f.GuestPath, isWalled(m), m.ID, preserveInode); err != nil {
			return err
		}
		if isSandboxedWall(m) {
			hostDst := baseDir
			if dstRel != "" && dstRel != "." {
				hostDst = filepath.Join(baseDir, filepath.FromSlash(dstRel))
			}
			addProcessCopyMount(m, hostDst, path.Clean(f.GuestPath))
		}
	}
	return nil
}

func isBoundSingleFileExtraRW(m *Manifest, hostDst, cleanGuest string) bool {
	if !isSandboxedWall(m) {
		return false
	}
	cleanHost := filepath.Clean(hostDst)
	for _, em := range m.Wall.ExtraRW {
		if path.Clean(em.Dest) == cleanGuest && filepath.Clean(em.Source) == cleanHost {
			return true
		}
	}
	return false
}

func addProcessCopyMount(m *Manifest, hostDst, guestPath string) {
	if m.Wall.WorkspaceGuest != "" {
		if _, inside := trimGuestPrefix(guestPath, m.Wall.WorkspaceGuest); inside {
			return
		}
	}
	for _, em := range m.Wall.ExtraRW {
		if em.Dest == guestPath {
			return
		}
	}
	m.Wall.ExtraRW = append(m.Wall.ExtraRW, WallMount{Source: hostDst, Dest: guestPath})
}

func placeFromStage(stageRoot *os.Root, stageRel, baseDir, dstRel, guestPath string, walled bool, sessionID string, preserveInode func(dstRel, guestPath string) bool) error {
	st, err := stageRoot.Lstat(stageRel)
	if err != nil {
		return fmt.Errorf("stat staged %s: %w", stageRel, err)
	}
	if st.Mode()&fs.ModeSymlink != 0 {
		return UserError("cp_path", "refused symbolic link in staged files", "Copy regular files and folders only.")
	}
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return fmt.Errorf("create target root for %s: %w", guestPath, err)
	}
	dstRoot, err := os.OpenRoot(baseDir)
	if err != nil {
		return fmt.Errorf("open target root for %s: %w", guestPath, err)
	}
	defer dstRoot.Close()

	if !st.IsDir() {
		if !st.Mode().IsRegular() {
			return UserError("cp_path", "refused non-regular staged file", "Copy regular files and folders only.")
		}
		if dstRel == "" || dstRel == "." {
			return UserError("cp_path", "invalid file copy destination "+api.CleanText(guestPath, 120),
				"Name a file path inside /home/agent, /work or /mnt.")
		}
		inPlace := preserveInode != nil && preserveInode(dstRel, guestPath)
		if err := copyFileBetweenRoots(stageRoot, stageRel, dstRoot, dstRel, st.Mode().Perm(), inPlace); err != nil {
			return err
		}
		if walled {
			AppendAuditEntry(sessionID, "copy_in", "", "", guestPath)
		}
		return nil
	}
	if dstRel != "" && dstRel != "." {
		if err := mkdirAllNoSymlinkInRoot(dstRoot, dstRel); err != nil {
			return err
		}
	} else {
		dstRel = ""
	}
	return copyDirBetweenRoots(stageRoot, stageRel, dstRoot, dstRel, guestPath, walled, sessionID, preserveInode)
}

func mkdirAllNoSymlinkInRoot(root *os.Root, dir string) error {
	if dir == "" || dir == "." {
		return nil
	}
	parts := strings.Split(dir, "/")
	cur := ""
	for i, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if i == 0 || cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		st, err := root.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			mkErr := root.Mkdir(cur, 0o700)
			if mkErr == nil {
				continue
			}
			if !errors.Is(mkErr, fs.ErrExist) {
				return fmt.Errorf("create folder %s: %w", cur, mkErr)
			}
			st, err = root.Lstat(cur)
		}
		if err != nil {
			return fmt.Errorf("inspect folder %s: %w", cur, err)
		}
		if st.Mode()&fs.ModeSymlink != 0 || !st.IsDir() {
			return UserError("cp_path", fmt.Sprintf("refused copy destination %s: symbolic link or non-folder in path", api.CleanText(cur, 120)),
				"Remove the symbolic link or conflicting entry from the session workspace and try again.")
		}
	}
	return nil
}

func copyDirBetweenRoots(srcRoot *os.Root, srcRel string, dstRoot *os.Root, dstRel, guestBase string, walled bool, sessionID string, preserveInode func(dstRel, guestPath string) bool) error {
	return readDirBatchInRoot(srcRoot, srcRel, func(e fs.DirEntry) error {
		childSrc := srcRel + "/" + e.Name()
		childDst := e.Name()
		if dstRel != "" {
			childDst = dstRel + "/" + e.Name()
		}
		childGuest := path.Join(guestBase, e.Name())
		fi, err := srcRoot.Lstat(childSrc)
		if err != nil {
			return fmt.Errorf("stat staged %s: %w", childSrc, err)
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return nil
		}
		if fi.IsDir() {
			if err := mkdirAllNoSymlinkInRoot(dstRoot, childDst); err != nil {
				return err
			}
			return copyDirBetweenRoots(srcRoot, childSrc, dstRoot, childDst, childGuest, walled, sessionID, preserveInode)
		}
		if !fi.Mode().IsRegular() {
			return nil
		}
		inPlace := preserveInode != nil && preserveInode(childDst, childGuest)
		if err := copyFileBetweenRoots(srcRoot, childSrc, dstRoot, childDst, fi.Mode().Perm(), inPlace); err != nil {
			return err
		}
		if walled {
			AppendAuditEntry(sessionID, "copy_in", "", "", childGuest)
		}
		return nil
	})
}

var errCopyTooBig = errors.New("copied file exceeds byte limit")

const rootReadDirBatchSize = 256

// readDirBatchInRoot iterates directory entries inside root/rel in bounded
// batches via os.File.ReadDir(rootReadDirBatchSize) instead of reading an
// entire directory into memory up front.
func readDirBatchInRoot(root *os.Root, rel string, visit func(fs.DirEntry) error) error {
	if rel == "" {
		rel = "."
	}
	f, err := root.Open(rel)
	if err != nil {
		return fmt.Errorf("open dir %s: %w", rel, err)
	}
	defer f.Close()
	for {
		entries, rerr := f.ReadDir(rootReadDirBatchSize)
		for _, e := range entries {
			if err := visit(e); err != nil {
				return err
			}
		}
		if errors.Is(rerr, io.EOF) {
			return nil
		}
		if rerr != nil {
			return fmt.Errorf("read dir %s: %w", rel, rerr)
		}
	}
}

func copyFileBetweenRoots(srcRoot *os.Root, srcRel string, dstRoot *os.Root, dstRel string, perm fs.FileMode, preserveInode bool) error {
	_, err := copyFileBetweenRootsOpts(srcRoot, srcRel, dstRoot, dstRel, perm, -1, preserveInode)
	return err
}

// copyFileBetweenRootsBounded copies one regular file between two os.Root
// handles without following symlinks. When maxBytes >= 0, reads are capped at
// maxBytes+1 bytes and any overflow removes the partial target and returns
// errCopyTooBig. It returns the exact number of bytes copied.
func copyFileBetweenRootsBounded(srcRoot *os.Root, srcRel string, dstRoot *os.Root, dstRel string, perm fs.FileMode, maxBytes int64) (int64, error) {
	return copyFileBetweenRootsOpts(srcRoot, srcRel, dstRoot, dstRel, perm, maxBytes, false)
}

func copyFileBetweenRootsOpts(srcRoot *os.Root, srcRel string, dstRoot *os.Root, dstRel string, perm fs.FileMode, maxBytes int64, preserveInode bool) (int64, error) {
	if perm == 0 {
		perm = 0o600
	}
	in, err := srcRoot.Open(srcRel)
	if err != nil {
		return 0, fmt.Errorf("open staged %s: %w", srcRel, err)
	}
	defer in.Close()
	if parent := path.Dir(dstRel); parent != "." {
		if err := mkdirAllNoSymlinkInRoot(dstRoot, parent); err != nil {
			return 0, err
		}
	}
	var existingRegular bool
	var initialPerm fs.FileMode
	if st, err := dstRoot.Lstat(dstRel); err == nil {
		if st.Mode()&fs.ModeSymlink != 0 || !st.Mode().IsRegular() {
			return 0, UserError("cp_path", fmt.Sprintf("refused copy target %s: existing symbolic link or non-regular file", api.CleanText(dstRel, 120)),
				"Remove the symbolic link or conflicting entry from the session workspace and try again.")
		}
		existingRegular = true
		initialPerm = st.Mode().Perm()
	} else if !errors.Is(err, fs.ErrNotExist) {
		return 0, fmt.Errorf("inspect target %s: %w", dstRel, err)
	}
	updateInPlace := preserveInode && existingRegular
	tmpPerm := perm
	if updateInPlace {
		tmpPerm = 0o600
	}
	out, tmpRel, err := createCopyinTemp(dstRoot, dstRel, tmpPerm)
	if err != nil {
		return 0, fmt.Errorf("create %s: %w", dstRel, err)
	}
	var src io.Reader = in
	if maxBytes >= 0 {
		src = io.LimitReader(in, maxBytes+1)
	}
	n, copyErr := io.Copy(out, src)
	if copyErr == nil && !updateInPlace {
		copyErr = out.Chmod(perm)
	}
	closeErr := out.Close()
	if copyErr != nil {
		_ = dstRoot.Remove(tmpRel)
		return n, fmt.Errorf("write %s: %w", dstRel, copyErr)
	}
	if closeErr != nil {
		_ = dstRoot.Remove(tmpRel)
		return n, fmt.Errorf("close %s: %w", dstRel, closeErr)
	}
	if maxBytes >= 0 && n > maxBytes {
		_ = dstRoot.Remove(tmpRel)
		return n, errCopyTooBig
	}
	if updateInPlace {
		err = overwriteExistingInPlace(dstRoot, tmpRel, dstRel, initialPerm, perm)
		_ = dstRoot.Remove(tmpRel)
		if err != nil {
			return n, err
		}
		return n, nil
	}
	if err := dstRoot.Rename(tmpRel, dstRel); err != nil {
		_ = dstRoot.Remove(tmpRel)
		return n, fmt.Errorf("replace %s: %w", dstRel, err)
	}
	return n, nil
}

// overwriteExistingInPlace writes the already-validated staged file tmpRel into
// an existing regular file dstRel without replacing its inode, so single-file
// bind mounts inside a running sandbox immediately see the updated contents.
func overwriteExistingInPlace(dstRoot *os.Root, tmpRel, dstRel string, initialPerm, perm fs.FileMode) error {
	staged, err := dstRoot.Open(tmpRel)
	if err != nil {
		return fmt.Errorf("reopen staged copy for %s: %w", dstRel, err)
	}
	defer staged.Close()

	restorePerm := false
	if initialPerm&0o200 == 0 {
		if err := dstRoot.Chmod(dstRel, initialPerm|0o200); err != nil {
			return fmt.Errorf("enable write on %s: %w", dstRel, err)
		}
		restorePerm = true
	}
	appliedPerm := false
	defer func() {
		if restorePerm && !appliedPerm {
			_ = dstRoot.Chmod(dstRel, initialPerm)
		}
	}()

	dst, err := dstRoot.OpenFile(dstRel, os.O_WRONLY, perm)
	if err != nil {
		return fmt.Errorf("open mounted %s: %w", dstRel, err)
	}
	dstInfo, err := dst.Stat()
	if err != nil {
		_ = dst.Close()
		return fmt.Errorf("stat mounted %s: %w", dstRel, err)
	}
	if !dstInfo.Mode().IsRegular() {
		_ = dst.Close()
		return UserError("cp_path", fmt.Sprintf("refused copy target %s: existing symbolic link or non-regular file", api.CleanText(dstRel, 120)),
			"Remove the symbolic link or conflicting entry from the session workspace and try again.")
	}
	written, copyErr := io.Copy(dst, staged)
	if copyErr == nil {
		copyErr = dst.Truncate(written)
	}
	if copyErr == nil {
		if copyErr = dst.Chmod(perm); copyErr == nil {
			appliedPerm = true
		}
	}
	closeErr := dst.Close()
	if copyErr != nil {
		return fmt.Errorf("update mounted %s: %w", dstRel, copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close mounted %s: %w", dstRel, closeErr)
	}
	return nil
}

func createCopyinTemp(dstRoot *os.Root, dstRel string, perm fs.FileMode) (*os.File, string, error) {
	dir := path.Dir(dstRel)
	for range 32 {
		name := ".copyin-" + NewID() + ".tmp"
		tmpRel := name
		if dir != "." {
			tmpRel = dir + "/" + name
		}
		f, err := dstRoot.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if err == nil {
			return f, tmpRel, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, "", fmt.Errorf("open temporary file %s: %w", tmpRel, err)
		}
	}
	return nil, "", fmt.Errorf("allocate temporary file for %s: %w", dstRel, fs.ErrExist)
}

func resolveCopyTarget(m *Manifest, guestPath string) (string, error) {
	baseDir, relPath, err := resolveCopyTargetRoot(m, guestPath)
	if err != nil {
		return "", err
	}
	if relPath == "" || relPath == "." {
		return baseDir, nil
	}
	return filepath.Join(baseDir, filepath.FromSlash(relPath)), nil
}

func resolveCopyTargetRoot(m *Manifest, guestPath string) (baseDir, relPath string, err error) {
	if !strings.HasPrefix(guestPath, "/") || strings.ContainsRune(guestPath, 0) || strings.ContainsFunc(guestPath, unicode.IsControl) {
		return "", "", UserError("cp_path", fmt.Sprintf("invalid guest copy path %q", api.CleanText(guestPath, 120)),
			"Use an absolute path or ~/… for the guest destination.")
	}
	clean := path.Clean(guestPath)
	if clean == "/" || strings.HasPrefix(clean, "/..") {
		return "", "", UserError("cp_path", fmt.Sprintf("invalid guest copy path %q", api.CleanText(guestPath, 120)),
			"Use a file or folder path inside /home/agent, /work or /mnt.")
	}
	if m.Wall != nil && m.Wall.WorkspaceHost != "" && m.Wall.WorkspaceGuest != "" {
		if rest, ok := trimGuestPrefix(clean, m.Wall.WorkspaceGuest); ok {
			return m.Wall.WorkspaceHost, rest, nil
		}
	}
	for _, guestHome := range []string{m.GuestHome(), api.DefaultGuestHome} {
		if rest, ok := trimGuestPrefix(clean, guestHome); ok {
			if isWalled(m) {
				return filepath.Join(paths.SessionDir(m.ID), "home"), rest, nil
			}
			h, err := os.UserHomeDir()
			if err != nil || h == "" {
				return "", "", fmt.Errorf("resolve host home directory: %w", err)
			}
			return h, rest, nil
		}
	}
	if rest, ok := trimGuestPrefix(clean, "/work"); ok {
		base := m.Cwd
		if m.Wall != nil && m.Wall.WorkspaceHost != "" {
			base = m.Wall.WorkspaceHost
		}
		return base, rest, nil
	}
	if rest, ok := trimGuestPrefix(clean, "/mnt"); ok {
		return filepath.Join(paths.SessionDir(m.ID), "mnt"), rest, nil
	}
	if isWalled(m) {
		return filepath.Join(paths.SessionDir(m.ID), "files"), strings.TrimPrefix(clean, "/"), nil
	}
	return string(filepath.Separator), strings.TrimPrefix(clean, "/"), nil
}

func trimGuestPrefix(clean, prefix string) (string, bool) {
	if clean == prefix {
		return "", true
	}
	if rest, ok := strings.CutPrefix(clean, prefix+"/"); ok {
		return rest, true
	}
	return "", false
}
