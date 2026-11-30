//go:build !linux

package chv

func punchZeroHoles(string) error { return nil }
