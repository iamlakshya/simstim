package rules

import (
	"bytes"
	"testing"
)

func TestEmbeddedRuleGettersReturnFreshCopies(t *testing.T) {
	getters := []struct {
		name string
		fn   func() []byte
	}{
		{"RangesTOML", RangesTOML},
		{"PresetsTOML", PresetsTOML},
		{"ClassifyTOML", ClassifyTOML},
		{"SecretPatternsTOML", SecretPatternsTOML},
	}
	for _, g := range getters {
		t.Run(g.name, func(t *testing.T) {
			first := g.fn()
			if len(first) == 0 {
				t.Fatalf("%s returned empty slice", g.name)
			}
			orig := bytes.Clone(first)
			first[0] ^= 0xff
			second := g.fn()
			if !bytes.Equal(second, orig) {
				t.Fatalf("%s mutation leaked into subsequent call", g.name)
			}
		})
	}
}
