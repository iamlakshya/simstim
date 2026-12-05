//go:build windows

package client

import "os"

func matchPluginEntryName(entryName, _ string, exts []string) (base string, priority int, ok bool) {
	return matchWindowsPluginName(entryName, exts)
}

func isExecutablePluginFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	return true
}
