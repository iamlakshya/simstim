//go:build unix && !darwin

package main

import "syscall"

// fileIdentityOf is a file's device and inode.
func fileIdentityOf(st *syscall.Stat_t) fileIdentity {
	//nolint:unconvert // Dev and Ino are uint64 on most Linux targets and narrower on some
	return fileIdentity{dev: uint64(st.Dev), ino: uint64(st.Ino)}
}
