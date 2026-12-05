//go:build linux

package testhome

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"strconv"
	"syscall"
)

func processIsZombie(pid int) bool {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH)
	}
	state, ok := parseProcStatState(data)
	return ok && (state == 'Z' || state == 'X' || state == 'x')
}

// parseProcStatState extracts the single-byte process state from /proc/<pid>/stat
// using the last ')' so comm names containing spaces or parentheses parse safely.
func parseProcStatState(data []byte) (byte, bool) {
	i := bytes.LastIndexByte(data, ')')
	if i < 0 || i+2 >= len(data) || data[i+1] != ' ' {
		return 0, false
	}
	return data[i+2], true
}
