//go:build !linux

package guest

import "context"

func applySandboxedSeedStageWith(context.Context, string, string, managedCmdStarter) error {
	return nil
}
