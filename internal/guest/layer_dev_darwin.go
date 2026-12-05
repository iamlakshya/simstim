//go:build darwin

package guest

import "syscall"

// devInoKeyOf is a file's identity for hard-link detection. Darwin's Dev is
// an int32; the key only tells files apart, so a negative Dev keeping its bit
// pattern in a uint64 is fine.
func devInoKeyOf(st *syscall.Stat_t) devInoKey {
	return devInoKey{
		dev: uint64(st.Dev), //nolint:gosec // G115: identity key, wrap-around keeps it unique
		ino: st.Ino,
	}
}
