//go:build darwin

package main

import "syscall"

// fileIdentityOf is a file's device and inode. Darwin's Dev is an int32; the
// identity only tells files apart, so a negative Dev keeping its bit pattern
// in a uint64 is fine.
func fileIdentityOf(st *syscall.Stat_t) fileIdentity {
	return fileIdentity{
		dev: uint64(st.Dev), //nolint:gosec // G115: identity only, wrap-around keeps it unique
		ino: st.Ino,
	}
}
