//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

var trustedSystemPrefixes = []string{"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"}

func hasTrustedSystemPrefix(p string) bool {
	clean := filepath.Clean(p)
	for _, pref := range trustedSystemPrefixes {
		if strings.HasPrefix(clean, pref) {
			return true
		}
	}
	return false
}

// findTrustedSystemBinary resolves a host binary strictly from fixed system
// locations (never PATH), verifying that the entry, its resolved target and
// its parent directory are root-owned and not group- or world-writable.
func findTrustedSystemBinary(name string, candidates []string) (string, error) {
	for _, cand := range candidates {
		resolved, ok := verifyTrustedBinary(cand)
		if ok {
			return resolved, nil
		}
	}
	return "", fmt.Errorf("trusted root-owned %s binary not found in standard system locations", name)
}

func verifyTrustedBinary(cand string) (string, bool) {
	if !hasTrustedSystemPrefix(cand) {
		return "", false
	}
	lfi, err := os.Lstat(cand)
	if err != nil {
		return "", false
	}
	lst, ok := lfi.Sys().(*syscall.Stat_t)
	if !ok || lst == nil || lst.Uid != 0 {
		return "", false
	}
	resolved := cand
	if lfi.Mode()&os.ModeSymlink != 0 {
		target, rerr := filepath.EvalSymlinks(cand)
		if rerr != nil || !hasTrustedSystemPrefix(target) {
			return "", false
		}
		resolved = target
	}
	rfi, err := os.Lstat(resolved)
	if err != nil || !rfi.Mode().IsRegular() {
		return "", false
	}
	perm := rfi.Mode().Perm()
	if perm&0o111 == 0 || perm&0o022 != 0 {
		return "", false
	}
	rst, ok := rfi.Sys().(*syscall.Stat_t)
	if !ok || rst == nil || rst.Uid != 0 {
		return "", false
	}
	dfi, err := os.Stat(filepath.Dir(resolved))
	if err != nil || !dfi.IsDir() || dfi.Mode().Perm()&0o022 != 0 {
		return "", false
	}
	dst, ok := dfi.Sys().(*syscall.Stat_t)
	if !ok || dst == nil || dst.Uid != 0 {
		return "", false
	}
	return resolved, true
}
