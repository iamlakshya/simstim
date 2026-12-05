//go:build !linux

// Package imagetest provides stubs on non-Linux hosts where process and gVisor
// walls do not run.
package imagetest

import (
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
)

// CoreTools is the minimal tool set used by supervisor integration tests.
var CoreTools = []string{"sh"}

// Cleanup is a no-op off Linux.
func Cleanup() {}

// SharedRootfs skips on non-Linux hosts.
func SharedRootfs(t testing.TB, _ []string, _ ...string) string {
	t.Helper()
	t.Skip("Linux rootfs tests require Linux")
	return ""
}

// BuildRootfs skips on non-Linux hosts.
func BuildRootfs(t testing.TB, _ []string, _ ...string) string {
	t.Helper()
	t.Skip("Linux rootfs tests require Linux")
	return ""
}

// SeedStore skips on non-Linux hosts.
func SeedStore(t testing.TB, _ string, _ []string, _ ...string) (api.ImageRecord, string) {
	t.Helper()
	t.Skip("Linux rootfs tests require Linux")
	return api.ImageRecord{}, ""
}
