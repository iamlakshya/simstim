package sandbox

import (
	"fmt"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
)

// CheckKeepPath validates one [sandbox] keep entry against POSIX relative path
// rules, shell startup files (internal/api) and agent-specific hook/config
// files declared in internal/agents (spec 6.11, 7.1).
func CheckKeepPath(raw string) (string, error) {
	clean, err := api.CheckKeepPath(raw)
	if err != nil {
		return "", err
	}
	if agents.IsRefusedPersistPath(clean) {
		return "", fmt.Errorf("sandbox.keep refuses %q because agents run hooks from it on start", clean)
	}
	return clean, nil
}

// OverlapsRefusedPersistPath reports whether clean (a cleaned POSIX relative
// path under the guest home) matches, lies inside, or is an ancestor of any
// shell startup path or agent-specific refused persistence path.
func OverlapsRefusedPersistPath(clean string) (string, bool) {
	if matched, ok := api.OverlapsRefusedStartupPath(clean); ok {
		return matched, true
	}
	return agents.OverlapsRefusedPersistPath(clean)
}
