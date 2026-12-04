//go:build linux

package hosttest

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

var procRoot = "/proc"

// isProcessZombie reports whether pid is in Linux zombie or dead state in
// /proc/<pid>/stat, meaning it has already exited and is only awaiting waitpid
// from its parent.
func isProcessZombie(pid int) bool {
	if pid <= 0 {
		return false
	}
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return false
	}
	s := string(b)
	rparen := strings.LastIndexByte(s, ')')
	if rparen < 0 || rparen+2 >= len(s) {
		return false
	}
	state := s[rparen+2]
	return state == 'Z' || state == 'X' || state == 'x'
}
