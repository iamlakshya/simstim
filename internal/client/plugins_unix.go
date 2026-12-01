//go:build !windows

package client

import (
	"os"
	"strings"
)

func matchPluginEntryName(entryName, prefix string, _ []string) (base string, priority int, ok bool) {
	if !strings.HasPrefix(entryName, prefix) {
		return "", 0, false
	}
	return entryName, 0, true
}

func isExecutablePluginFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	return info.Mode().Perm()&0o111 != 0
}
