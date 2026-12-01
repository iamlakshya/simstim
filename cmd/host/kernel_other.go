//go:build !linux

package main

func hostKernelRelease() string { return "" }
