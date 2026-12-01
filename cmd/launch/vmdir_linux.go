//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func openRootFileNoFollowNonBlock(root *os.Root, name string, flag int, perm os.FileMode) (*os.File, error) {
	f, err := root.OpenFile(name, flag|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, perm)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", name, err)
	}
	return f, nil
}

// openSessionLogInRoot opens vms/<id>/vmm.log strictly through os.Root with
// O_NOFOLLOW|O_NONBLOCK so symlinks and FIFOs can never redirect or block root
// while holding slot/session locks, then sets ownership and 0660 on the fd.
func openSessionLogInRoot(vmsDir, sessionID string, uid, gid int, ops runtimeOps) (*os.File, error) {
	vmsRoot, err := os.OpenRoot(vmsDir)
	if err != nil {
		return nil, fmt.Errorf("open vms dir: %w", err)
	}
	defer vmsRoot.Close()
	sessRoot, err := vmsRoot.OpenRoot(sessionID)
	if err != nil {
		return nil, fmt.Errorf("open session vm dir: %w", err)
	}
	defer sessRoot.Close()

	logFile, err := sessRoot.OpenFile("vmm.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o660)
	if err != nil {
		return nil, fmt.Errorf("open vmm log: %w", err)
	}
	fi, err := logFile.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		_ = logFile.Close()
		return nil, errors.New("vmm.log is not a regular file")
	}
	_, _ = unix.FcntlInt(logFile.Fd(), unix.F_SETFL, unix.O_WRONLY|unix.O_APPEND)
	if err := ops.ChownFile(logFile, uid, gid); err != nil {
		_ = logFile.Close()
		return nil, fmt.Errorf("chown vmm log: %w", err)
	}
	if err := logFile.Chmod(0o660); err != nil {
		_ = logFile.Close()
		return nil, fmt.Errorf("chmod vmm log: %w", err)
	}
	return logFile, nil
}
