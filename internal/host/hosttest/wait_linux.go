//go:build linux

package hosttest

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

var procRoot = "/proc"

const pfForkNoExec = 0x40 // Linux PF_FORKNOEXEC: forked, execve not yet finished

func readProcStat(pid int) (state byte, ppid int, flags uint64, ok bool) {
	if pid <= 0 {
		return 0, 0, 0, false
	}
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, 0, 0, false
	}
	s := string(b)
	rparen := strings.LastIndexByte(s, ')')
	if rparen < 0 || rparen+1 >= len(s) {
		return 0, 0, 0, false
	}
	fields := strings.Fields(s[rparen+1:])
	if len(fields) < 2 || len(fields[0]) != 1 {
		return 0, 0, 0, false
	}
	parent, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, 0, 0, false
	}
	var procFlags uint64
	if len(fields) >= 7 {
		procFlags, err = strconv.ParseUint(fields[6], 10, 64)
		if err != nil {
			return 0, 0, 0, false
		}
	}
	return fields[0][0], parent, procFlags, true
}

func isDeadState(state byte) bool {
	return state == 'Z' || state == 'X' || state == 'x'
}

// isProcessZombie reports whether pid is in Linux zombie or dead state in
// /proc/<pid>/stat, meaning it has already exited and is only awaiting waitpid
// from its parent.
func isProcessZombie(pid int) bool {
	state, _, _, ok := readProcStat(pid)
	return ok && isDeadState(state)
}
