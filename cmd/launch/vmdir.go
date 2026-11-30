package main

import (
	"errors"
	"fmt"
	"os"
)

func ensureSubdirInRoot(parentRoot *os.Root, name string, uid, gid int, ops runtimeOps) (*os.Root, error) {
	fi, err := parentRoot.Lstat(name)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("stat %s: %w", name, err)
		}
		if merr := parentRoot.Mkdir(name, 0o770); merr != nil && !errors.Is(merr, os.ErrExist) {
			return nil, fmt.Errorf("mkdir %s: %w", name, merr)
		}
	} else if !fi.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", name)
	}
	subRoot, err := parentRoot.OpenRoot(name)
	if err != nil {
		return nil, fmt.Errorf("open dir %s: %w", name, err)
	}
	if err := chmodChownDirRoot(subRoot, name, uid, gid, ops); err != nil {
		_ = subRoot.Close()
		return nil, err
	}
	return subRoot, nil
}

// chmodChownDirRoot sets ownership and mode 02770 strictly on the open
// directory file descriptor inside root (fchown BEFORE fchmod so fchown never
// strips the setgid bit, and zero raw-path chmod/lchown calls).
func chmodChownDirRoot(dirRoot *os.Root, label string, uid, gid int, ops runtimeOps) error {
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
	if err := df.Chmod(os.ModeSetgid | 0o770); err != nil {
		return fmt.Errorf("chmod %s: %w", label, err)
	}
	return nil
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
// parent without ever following a symlink.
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
	sub, err := parent.OpenRoot(name)
	if err != nil {
		return fmt.Errorf("open dir %s: %w", name, err)
	}
	df, err := sub.Open(".")
	if err != nil {
		_ = sub.Close()
		return fmt.Errorf("open dir entries %s: %w", name, err)
	}
	names, rerr := df.Readdirnames(-1)
	_ = df.Close()
	if rerr != nil {
		_ = sub.Close()
		return fmt.Errorf("read dir entries %s: %w", name, rerr)
	}
	for _, child := range names {
		if err := removeTreeInRoot(sub, child); err != nil {
			_ = sub.Close()
			return err
		}
	}
	_ = sub.Close()
	if err := parent.Remove(name); err != nil {
		return fmt.Errorf("remove dir %s: %w", name, err)
	}
	return nil
}
