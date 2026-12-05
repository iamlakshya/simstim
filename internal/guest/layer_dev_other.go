//go:build unix && !darwin

package guest

import "syscall"

// devInoKeyOf is a file's identity for hard-link detection.
func devInoKeyOf(st *syscall.Stat_t) devInoKey {
	//nolint:unconvert // Dev and Ino are uint64 on most Linux architectures and narrower on some
	return devInoKey{dev: uint64(st.Dev), ino: uint64(st.Ino)}
}
