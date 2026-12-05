package sandbox

import (
	"bytes"
	"fmt"
	"strings"

	tomlv2 "github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/api"
)

var strippedMirrorTOMLCredKeys = map[string]bool{
	"openai_api_key":            true,
	"api_key":                   true,
	"experimental_bearer_token": true,
	"bearer_token":              true,
	"access_token":              true,
	"refresh_token":             true,
}

// StripSensitiveTOMLKeys recursively removes inline credential keys from a
// decoded TOML document, including nested tables and arrays of tables (`[[...]]`).
// It reports whether any key was removed.
func StripSensitiveTOMLKeys(m map[string]any) bool {
	if m == nil {
		return false
	}
	removed := false
	for k, v := range m {
		if strippedMirrorTOMLCredKeys[strings.ToLower(k)] {
			delete(m, k)
			removed = true
			continue
		}
		if stripSensitiveTOMLValue(v) {
			removed = true
		}
	}
	return removed
}

func stripSensitiveTOMLValue(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		return StripSensitiveTOMLKeys(x)
	case []any:
		removed := false
		for _, elem := range x {
			if stripSensitiveTOMLValue(elem) {
				removed = true
			}
		}
		return removed
	case []map[string]any:
		removed := false
		for _, elem := range x {
			if StripSensitiveTOMLKeys(elem) {
				removed = true
			}
		}
		return removed
	default:
		return false
	}
}

// SanitizeMirrorHomeFileData strips inline credential keys from mirrored TOML
// settings files (such as ~/.codex/config.toml) before they leave the laptop,
// before they are stored on host disk, and before they are written in the guest.
// Malformed TOML is refused so unparseable files cannot smuggle credentials.
func SanitizeMirrorHomeFileData(relPath string, data []byte) ([]byte, error) {
	if !strings.HasSuffix(strings.ToLower(relPath), ".toml") {
		return data, nil
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return data, nil
	}
	var doc map[string]any
	if err := tomlv2.Unmarshal(data, &doc); err != nil {
		cleanRel := api.CleanText(relPath, 120)
		hint := fmt.Sprintf("Fix the TOML syntax in %s.", cleanRel)
		return nil, fmt.Errorf("mirrored TOML setting %q could not be parsed (%w). Try: %s", cleanRel, err, hint)
	}
	if !StripSensitiveTOMLKeys(doc) {
		return data, nil
	}
	out, err := tomlv2.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("encode sanitized TOML setting %q: %w", api.CleanText(relPath, 120), err)
	}
	return out, nil
}
