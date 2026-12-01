// Package rules embeds shared network policy rule tables used by both
// internal/grant and internal/egress (decision 0064: one source of truth).
package rules

import _ "embed"

//go:embed ranges.toml
var rangesTOML string

//go:embed presets.toml
var presetsTOML string

//go:embed classify.toml
var classifyTOML string

//go:embed secrets-patterns.toml
var secretPatternsTOML string

// RangesTOML returns a fresh copy of the embedded refused IP ranges table
// (ranges.toml).
func RangesTOML() []byte { return []byte(rangesTOML) }

// PresetsTOML returns a fresh copy of the embedded built-in network presets
// table (presets.toml).
func PresetsTOML() []byte { return []byte(presetsTOML) }

// ClassifyTOML returns a fresh copy of the embedded fixed-deny rule table for
// network.unknown = "classify" (isolation spec 7.8).
func ClassifyTOML() []byte { return []byte(classifyTOML) }

// SecretPatternsTOML returns a fresh copy of the embedded credential token
// shapes table (secrets-patterns.toml), shared by egress, session logs and
// debug bundles (decision 0064: one source of truth).
func SecretPatternsTOML() []byte { return []byte(secretPatternsTOML) }
