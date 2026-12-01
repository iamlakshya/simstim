//go:build !linux

package chv

import "context"

func punchZeroHoles(context.Context, string) error { return nil }
