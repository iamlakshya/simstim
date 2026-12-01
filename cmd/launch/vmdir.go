package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

func ensureSubdirInRoot(parentRoot *os.Root, name string, uid, gid int, ops runtimeOps) (*os.Root, error) {
	return ensureDirModeInRoot(parentRoot, name, uid, gid, os.ModeSetgid|0o770, ops)
}

func ensureDirModeInRoot(parentRoot *os.Root, name string, uid, gid int, mode os.FileMode, ops runtimeOps) (*os.Root, error) {
	fi, err := parentRoot.Lstat(name)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("stat %s: %w", name, err)
		}
		if merr := parentRoot.Mkdir(name, mode.Perm()); merr != nil && !errors.Is(merr, os.ErrExist) {
			return nil, fmt.Errorf("mkdir %s: %w", name, merr)
		}
	} else if !fi.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", name)
	}
	subRoot, err := parentRoot.OpenRoot(name)
	if err != nil {
		return nil, fmt.Errorf("open dir %s: %w", name, err)
	}
	if err := chmodChownDirRootMode(subRoot, name, uid, gid, mode, ops); err != nil {
		_ = subRoot.Close()
		return nil, err
	}
	return subRoot, nil
}

// chmodChownDirRoot sets ownership and mode 02770 strictly on the open
// directory file descriptor inside root (fchown BEFORE fchmod so fchown never
// strips the setgid bit, and zero raw-path chmod/lchown calls).
func chmodChownDirRoot(dirRoot *os.Root, label string, uid, gid int, ops runtimeOps) error {
	return chmodChownDirRootMode(dirRoot, label, uid, gid, os.ModeSetgid|0o770, ops)
}

func chmodChownDirRootMode(dirRoot *os.Root, label string, uid, gid int, mode os.FileMode, ops runtimeOps) error {
	df, err := dirRoot.Open(".")
	if err != nil {
		return fmt.Errorf("open dir fd %s: %w", label, err)
	}
	defer df.Close()
	fi, err := df.Stat()
	if err != nil || !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", label)
	}
	if err := ops.ChownFile(df, uid, gid); err != nil {
		return fmt.Errorf("chown %s: %w", label, err)
	}
	if err := df.Chmod(mode); err != nil {
		return fmt.Errorf("chmod %s: %w", label, err)
	}
	return nil
}

// writeFileAtomicInRoot writes raw to name inside root using a random
// O_CREATE|O_EXCL temporary file, setting ownership before mode, syncing the
// file, atomically renaming into place, and fsyncing the directory.
func writeFileAtomicInRoot(root *os.Root, name string, raw []byte, mode os.FileMode, uid, gid int, ops runtimeOps) error {
	base := filepath.Base(name)
	if base == "" || base == "." || base == ".." || base != name {
		return fmt.Errorf("invalid file name %q", name)
	}
	tmp := "." + base + "." + randomHex8() + ".tmp"
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return fmt.Errorf("create temp %s: %w", base, err)
	}
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = root.Remove(tmp)
		}
	}()
	if _, err := f.Write(raw); err != nil {
		return fmt.Errorf("write %s: %w", base, err)
	}
	if err := ops.ChownFile(f, uid, gid); err != nil {
		return fmt.Errorf("chown %s: %w", base, err)
	}
	if err := f.Chmod(mode); err != nil {
		return fmt.Errorf("chmod %s: %w", base, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", base, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", base, err)
	}
	if err := root.Rename(tmp, base); err != nil {
		return fmt.Errorf("rename %s: %w", base, err)
	}
	ok = true
	ops.DirFSync(root)
	return nil
}

// writeConfigInSlotRun writes fc.json / nitro-fc.json inside the root-owned
// slots/<NN>.run/ directory (mode 0750 root:slotGID, file 0640 root:slotGID)
// so an unprivileged caller with write access to vms/<id>/ can never unlink
// or replace the validated VMM configuration before bwrap reads it.
func writeConfigInSlotRun(slotsDir string, slotIdx int, name string, raw []byte, slotGID int, ops runtimeOps) error {
	slotsRoot, err := os.OpenRoot(slotsDir)
	if err != nil {
		return fmt.Errorf("open slots root: %w", err)
	}
	defer slotsRoot.Close()

	runRoot, err := ensureDirModeInRoot(slotsRoot, slotRunDirName(slotIdx), 0, slotGID, 0o750, ops)
	if err != nil {
		return err
	}
	defer runRoot.Close()

	return writeFileAtomicInRoot(runRoot, filepath.Base(name), raw, 0o640, 0, slotGID, ops)
}

func cleanupSlotRunConfig(slotsRoot *os.Root, idx int) {
	if slotsRoot == nil || idx < 0 {
		return
	}
	runRoot, err := slotsRoot.OpenRoot(slotRunDirName(idx))
	if err != nil {
		return
	}
	defer runRoot.Close()
	for _, name := range []string{"fc.json", "nitro-fc.json"} {
		_ = runRoot.Remove(name)
	}
}

func prepareSessionVMDir(vmsDir, stagingDir, sessionID string, diskBytes int64, slotUID, callerGID int, ops runtimeOps) error {
	vmsRoot, err := os.OpenRoot(vmsDir)
	if err != nil {
		return fmt.Errorf("open vms dir: %w", err)
	}
	defer vmsRoot.Close()

	sessRoot, err := ensureSubdirInRoot(vmsRoot, sessionID, slotUID, callerGID, ops)
	if err != nil {
		return err
	}
	defer sessRoot.Close()

	// Refuse any symlink, FIFO or device inside vms/<id>/ and chown/chmod
	// existing regular files and checkpoints/ strictly through os.Root and
	// open file descriptors (isolation spec 21.9).
	if err := chownVMTree(sessRoot, slotUID, callerGID, ops, 0); err != nil {
		return err
	}

	// Remove stale socket files before VMM start (never following symlinks).
	for _, sock := range []string{"vmm.sock", "vsock.sock"} {
		if fi, serr := sessRoot.Lstat(sock); serr == nil {
			if fi.IsDir() {
				return fmt.Errorf("%s is a directory", sock)
			}
			if err := sessRoot.Remove(sock); err != nil {
				return fmt.Errorf("remove stale socket %s: %w", sock, err)
			}
		}
	}

	return ensureSessionDiskInRoot(sessRoot, stagingDir, diskBytes, slotUID, callerGID, ops)
}

func ensureSessionDiskInRoot(sessRoot *os.Root, stagingDir string, diskBytes int64, slotUID, callerGID int, ops runtimeOps) error {
	_, derr := sessRoot.Lstat("session.disk")
	if errors.Is(derr, os.ErrNotExist) {
		if err := ops.EnsureDisk(sessRoot, stagingDir, diskBytes, slotUID, callerGID); err != nil {
			return fmt.Errorf("create session.disk: %w", err)
		}
		return nil
	}
	if derr != nil {
		return fmt.Errorf("stat session.disk: %w", derr)
	}
	f, err := openRootFileNoFollowNonBlock(sessRoot, "session.disk", os.O_RDONLY, 0)
	if err != nil {
		return fmt.Errorf("open session.disk: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return errors.New("session.disk is not a regular file")
	}
	if fi.Size() <= 0 {
		return errors.New("session.disk is empty")
	}
	if err := ops.ChownFile(f, slotUID, callerGID); err != nil {
		return fmt.Errorf("chown session.disk: %w", err)
	}
	if err := f.Chmod(0o660); err != nil {
		return fmt.Errorf("chmod session.disk: %w", err)
	}
	return nil
}

func chownVMTree(root *os.Root, slotUID, callerGID int, ops runtimeOps, depth int) error {
	if depth > 2 {
		return errors.New("unexpected directory nesting inside vm directory")
	}
	df, err := root.Open(".")
	if err != nil {
		return fmt.Errorf("open vm dir: %w", err)
	}
	names, rerr := df.Readdirnames(-1)
	_ = df.Close()
	if rerr != nil {
		return fmt.Errorf("read vm dir: %w", rerr)
	}
	for _, name := range names {
		fi, err := root.Lstat(name)
		if err != nil {
			return fmt.Errorf("stat %s: %w", name, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refused symlink %q inside vm directory", name)
		}
		if fi.IsDir() {
			if err := chownVMSubdir(root, name, slotUID, callerGID, ops, depth); err != nil {
				return err
			}
			continue
		}
		if fi.Mode().IsRegular() {
			if err := chownVMRegularFile(root, name, slotUID, callerGID, ops); err != nil {
				return err
			}
			continue
		}
		if fi.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("refused non-regular entry %q inside vm directory", name)
		}
	}
	return nil
}

func chownVMRegularFile(root *os.Root, name string, slotUID, callerGID int, ops runtimeOps) error {
	f, err := openRootFileNoFollowNonBlock(root, name, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	sfi, err := f.Stat()
	if err != nil || !sfi.Mode().IsRegular() {
		return fmt.Errorf("refused non-regular file %q inside vm directory", name)
	}
	if err := ops.ChownFile(f, slotUID, callerGID); err != nil {
		return fmt.Errorf("chown %s: %w", name, err)
	}
	if err := f.Chmod(0o660); err != nil {
		return fmt.Errorf("chmod %s: %w", name, err)
	}
	return nil
}

func chownVMSubdir(root *os.Root, name string, slotUID, callerGID int, ops runtimeOps, depth int) error {
	subRoot, err := root.OpenRoot(name)
	if err != nil {
		return fmt.Errorf("open subdir %s: %w", name, err)
	}
	defer subRoot.Close()
	if err := chmodChownDirRoot(subRoot, name, slotUID, callerGID, ops); err != nil {
		return err
	}
	return chownVMTree(subRoot, slotUID, callerGID, ops, depth+1)
}

// removeTreeInRoot deletes name (and its children if it is a directory) inside
// parent without ever following a symlink, keeping open file descriptors
// bounded regardless of tree depth.
func removeTreeInRoot(parent *os.Root, name string) error {
	fi, err := parent.Lstat(name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat %s: %w", name, err)
	}
	if !fi.IsDir() {
		if err := parent.Remove(name); err != nil {
			return fmt.Errorf("remove %s: %w", name, err)
		}
		return nil
	}
	type frame struct {
		rel      string
		expanded bool
	}
	stack := []frame{{rel: name}}
	for len(stack) > 0 {
		top := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if top.expanded {
			if err := removeIfExists(parent, top.rel); err != nil {
				return fmt.Errorf("remove dir %s: %w", top.rel, err)
			}
			continue
		}
		subdirs, err := removeLeavesAndListSubdirs(parent, top.rel)
		if err != nil {
			return err
		}
		stack = append(stack, frame{rel: top.rel, expanded: true})
		for _, sub := range subdirs {
			stack = append(stack, frame{rel: sub})
		}
	}
	return nil
}

func removeLeavesAndListSubdirs(parent *os.Root, rel string) ([]string, error) {
	df, err := parent.Open(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("open dir %s: %w", rel, err)
	}
	names, rerr := df.Readdirnames(-1)
	_ = df.Close()
	if rerr != nil {
		return nil, fmt.Errorf("read dir entries %s: %w", rel, rerr)
	}
	var subdirs []string
	for _, child := range names {
		childRel := filepath.Join(rel, child)
		cfi, cerr := parent.Lstat(childRel)
		if cerr != nil {
			if errors.Is(cerr, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("stat %s: %w", childRel, cerr)
		}
		if cfi.IsDir() {
			subdirs = append(subdirs, childRel)
			continue
		}
		if err := removeIfExists(parent, childRel); err != nil {
			return nil, fmt.Errorf("remove %s: %w", childRel, err)
		}
	}
	return subdirs, nil
}

func removeIfExists(parent *os.Root, rel string) error {
	if err := parent.Remove(rel); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", rel, err)
	}
	return nil
}
