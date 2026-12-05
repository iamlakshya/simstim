package host

import (
	"fmt"

	"github.com/iamlakshya/simstim/internal/api"
)

// resolveMergedDecoys merges the policy's sandbox.decoys with the session's
// own choice: either one saying false turns decoys off.
func resolveMergedDecoys(policyDecoys, argDecoys *bool) *bool {
	if (policyDecoys != nil && !*policyDecoys) || (argDecoys != nil && !*argDecoys) {
		f := false
		return &f
	}
	if policyDecoys != nil {
		v := *policyDecoys
		return &v
	}
	if argDecoys != nil {
		v := *argDecoys
		return &v
	}
	return nil
}

// resolveMergedDecoysWithLock is resolveMergedDecoys, refusing a session
// override of a locked sandbox.decoys with policy_locked.
func resolveMergedDecoysWithLock(pol *api.Policy, argDecoys *bool) (*bool, error) {
	if pol != nil && argDecoys != nil {
		if lockLayer, ok := pol.LockedKeys["sandbox.decoys"]; ok && pol.Sandbox.Decoys != nil && *pol.Sandbox.Decoys != *argDecoys {
			return nil, UserError("policy_locked",
				fmt.Sprintf("sandbox.decoys is locked to %t by %s and cannot be changed to %t", *pol.Sandbox.Decoys, lockLayer, *argDecoys),
				"Edit [lock] in config.toml or drop the conflicting override.")
		}
	}
	var polDecoys *bool
	if pol != nil {
		polDecoys = pol.Sandbox.Decoys
	}
	return resolveMergedDecoys(polDecoys, argDecoys), nil
}
