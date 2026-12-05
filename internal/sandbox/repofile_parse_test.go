package sandbox

import (
	"slices"
	"testing"
)

func TestParseRepoFileBytesSharedSchemaAndValues(t *testing.T) {
	t.Parallel()
	rel := RepoFileRel()

	// Valid document with UTF-8 BOM, whitespace trimming, and duplicate rule deduplication.
	valid := append([]byte{0xef, 0xbb, 0xbf}, []byte(`
[sandbox]
wall = " gvisor "
preset = "balanced"

[network]
unknown = "deny"
lan = false
allow = ["api.github.com", " api.github.com "]
deny = ["evil.example", "evil.example"]
`)...)
	parsed, issues := ParseRepoFileBytes(rel, valid)
	if len(issues) != 0 {
		t.Fatalf("valid document returned issues: %+v", issues)
	}
	if parsed.Wall != "gvisor" || parsed.Preset != "balanced" || parsed.Unknown != "deny" || parsed.LAN == nil || *parsed.LAN {
		t.Fatalf("parsed = %+v", parsed)
	}
	if !slices.Equal(parsed.Allow, []string{"api.github.com"}) || !slices.Equal(parsed.Deny, []string{"evil.example"}) {
		t.Fatalf("deduped rules = allow:%v deny:%v", parsed.Allow, parsed.Deny)
	}

	// Disallowed tables, disallowed keys, case-folding duplicates, and bad values all reported deterministically.
	bad := `
[classifier]
judge = "none"

[sandbox]
host = "box"
wall = "bogus"
preset = "wide"

[network]
unknown = "maybe"
allow = ["*.vercel.app"]
`
	_, issues = ParseRepoFileBytes(rel, []byte(bad))
	codes := map[string]int{}
	for _, iss := range issues {
		codes[iss.Code]++
	}
	if codes["layer_key"] != 2 || codes["bad_value"] != 2 || codes["sandbox_preset_invalid"] != 1 || codes["network_unknown_invalid"] != 1 {
		t.Fatalf("issues = %+v (codes=%v)", issues, codes)
	}
}
