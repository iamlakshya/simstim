// Package rules embeds shared network policy rule tables used by both
// internal/grant and internal/egress (decision 0064: one source of truth).
package rules

import _ "embed"

// RangesTOML holds the embedded refused IP ranges table (ranges.toml).
//
//go:embed ranges.toml
var RangesTOML []byte

// PresetsTOML holds the embedded built-in network presets table (presets.toml).
//
//go:embed presets.toml
var PresetsTOML []byte

// ClassifyTOML holds the embedded fixed-deny rule table for
// network.unknown = "classify" (isolation spec 7.8).
//
//go:embed classify.toml
var ClassifyTOML []byte

// SecretPatternsTOML holds the embedded credential token shapes table
// (secrets-patterns.toml), shared by egress, session logs and debug bundles
// (decision 0064: one source of truth).
//
//go:embed secrets-patterns.toml
var SecretPatternsTOML []byte
