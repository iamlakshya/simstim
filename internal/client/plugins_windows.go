//go:build windows

package client

import "os"

func matchPluginEntryName(entryName, prefix string, exts []string) (base string, priority int, ok bool) {
	return matchWindowsPluginName(entryName, prefix, exts)
}

func isExecutablePluginFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	return true
}
