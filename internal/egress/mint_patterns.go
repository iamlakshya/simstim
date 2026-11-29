package egress

import (
	"fmt"
	"regexp"

	"github.com/iamlakshya/simstim/internal/redact"
)

type compiledSecretPattern struct {
	id          string
	description string
	source      string
	re          *regexp.Regexp
}

func builtinSecretPatterns() ([]compiledSecretPattern, error) {
	pats, err := redact.Patterns()
	if err != nil {
		return nil, fmt.Errorf("egress: %w", err)
	}
	out := make([]compiledSecretPattern, len(pats))
	for i, p := range pats {
		out[i] = compiledSecretPattern{
			id:          p.ID,
			description: p.Description,
			source:      p.Source,
			re:          p.Re,
		}
	}
	return out, nil
}
