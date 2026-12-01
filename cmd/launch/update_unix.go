//go:build unix

package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

type fileIdentity struct {
	dev uint64
	ino uint64
}

func statFileIdentity(path string, followSymlink bool) (fileIdentity, bool) {
	var (
		fi  os.FileInfo
		err error
	)
	if followSymlink {
		fi, err = os.Stat(path)
	} else {
		fi, err = os.Lstat(path)
	}
	if err != nil {
		return fileIdentity{}, false
	}
	return fileIdentityFromInfo(fi)
}

func statRootFileIdentity(root *os.Root, name string) (fileIdentity, bool) {
	fi, err := root.Lstat(name)
	if err != nil {
		return fileIdentity{}, false
	}
	return fileIdentityFromInfo(fi)
}

func fileIdentityFromInfo(fi os.FileInfo) (fileIdentity, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return fileIdentity{}, false
	}
	//nolint:unconvert // Dev/Ino widths differ across Unix targets (uint64 on Linux, int32/uint64 on Darwin).
	return fileIdentity{dev: uint64(st.Dev), ino: uint64(st.Ino)}, true
}

func flockDirWithDeadline(f *os.File, deadline time.Time) error {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return nil
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			return fmt.Errorf("flock launcher directory: %w", err)
		}
		if !time.Now().Before(deadline) {
			return errors.New("timed out waiting for launcher update lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func unlockDir(f *os.File) {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		if !errors.Is(err, syscall.EINTR) {
			return
		}
	}
}
