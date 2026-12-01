//go:build !linux

package microvm

import "errors"

// KernelRelease returns "" on non-Linux platforms.
func KernelRelease() string { return "" }

// CheckKVMRW returns an unsupported error on non-Linux platforms.
func CheckKVMRW(string) error { return errors.New("KVM requires Linux") }
