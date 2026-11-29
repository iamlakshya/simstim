//go:build !linux

package guest

import "context"

func applySandboxedSeedStage(context.Context, string, string) error { return nil }
