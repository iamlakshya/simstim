package egress

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/pelletier/go-toml/v2"
)

type secretPatternFile struct {
	Patterns []secretPatternEntry `toml:"patterns"`
}

type secretPatternEntry struct {
	ID          string `toml:"id"`
	Description string `toml:"description"`
	Regex       string `toml:"regex"`
	Source      string `toml:"source"`
}

type compiledSecretPattern struct {
	id          string
	description string
	source      string
	re          *regexp.Regexp
}

var (
	loadSecretPatternsOnce sync.Once
	loadedSecretPatterns   []compiledSecretPattern
	errLoadSecretPatterns  error
)

func builtinSecretPatterns() ([]compiledSecretPattern, error) {
	loadSecretPatternsOnce.Do(func() {
		raw, err := rulesFS.ReadFile("rules/secrets-patterns.toml")
		if err != nil {
			errLoadSecretPatterns = fmt.Errorf("egress: read embedded rules/secrets-patterns.toml: %w", err)
			return
		}
		var pf secretPatternFile
		if err := toml.Unmarshal(raw, &pf); err != nil {
			errLoadSecretPatterns = fmt.Errorf("egress: decode embedded rules/secrets-patterns.toml: %w", err)
			return
		}
		out := make([]compiledSecretPattern, 0, len(pf.Patterns))
		for _, p := range pf.Patterns {
			if strings.TrimSpace(p.ID) == "" || strings.TrimSpace(p.Regex) == "" {
				errLoadSecretPatterns = errors.New("egress: rules/secrets-patterns.toml entry missing id or regex")
				return
			}
			if strings.TrimSpace(p.Source) == "" {
				errLoadSecretPatterns = fmt.Errorf("egress: rules/secrets-patterns.toml entry %q missing source link", p.ID)
				return
			}
			re, rerr := regexp.Compile(p.Regex)
			if rerr != nil {
				errLoadSecretPatterns = fmt.Errorf("egress: compile pattern %q: %w", p.ID, rerr)
				return
			}
			out = append(out, compiledSecretPattern{
				id:          p.ID,
				description: p.Description,
				source:      p.Source,
				re:          re,
			})
		}
		loadedSecretPatterns = out
	})
	return loadedSecretPatterns, errLoadSecretPatterns
}
