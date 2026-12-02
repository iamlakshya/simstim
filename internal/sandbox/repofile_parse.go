package sandbox

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	tomlv2 "github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/grant"
)

type repoFileDoc struct {
	Sandbox repoFileSandbox `toml:"sandbox"`
	Network repoFileNetwork `toml:"network"`
}

type repoFileSandbox struct {
	Wall   string `toml:"wall"`
	Preset string `toml:"preset"`
}

type repoFileNetwork struct {
	Allow   []string `toml:"allow"`
	Deny    []string `toml:"deny"`
	Unknown string   `toml:"unknown"`
	LAN     *bool    `toml:"lan"`
}

// ParsedRepoFile holds the normalised settings parsed from .<name>/sandbox.toml.
type ParsedRepoFile struct {
	Wall    string
	Preset  string
	Unknown string
	LAN     *bool
	Allow   []string
	Deny    []string
}

// RepoFileIssue describes one syntax, schema or value problem found while
// parsing .<name>/sandbox.toml.
type RepoFileIssue struct {
	Key           []string
	Code          string
	Message       string
	ConfigMessage string
	Hint          string
	RawValue      string
	Allowed       []string
	Err           error
}

// ParseRepoFileBytes parses and validates a repository's .<name>/sandbox.toml
// document, returning the normalised settings and every issue found in
// deterministic order. Both the host startup parser and client config check
// share this function so their schema and domain rules never drift.
func ParseRepoFileBytes(rel string, raw []byte) (ParsedRepoFile, []RepoFileIssue) {
	body := bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})

	var rawDoc map[string]any
	if err := tomlv2.Unmarshal(body, &rawDoc); err != nil {
		return ParsedRepoFile{}, []RepoFileIssue{repoFileTOMLIssue(rel, err)}
	}
	issues := checkRepoFileKeys(rel, rawDoc)

	var doc repoFileDoc
	if len(issues) == 0 {
		dec := tomlv2.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&doc); err != nil {
			return ParsedRepoFile{}, []RepoFileIssue{repoFileTOMLIssue(rel, err)}
		}
	} else {
		if err := tomlv2.Unmarshal(body, &doc); err != nil {
			issues = append(issues, repoFileTOMLIssue(rel, err))
			return ParsedRepoFile{}, issues
		}
	}

	parsed, valIssues := validateRepoFileValues(rel, doc)
	issues = append(issues, valIssues...)
	return parsed, issues
}

func checkRepoFileKeys(rel string, doc map[string]any) []RepoFileIssue {
	allowedTop := map[string]map[string]bool{
		"sandbox": {"wall": true, "preset": true},
		"network": {"allow": true, "deny": true, "unknown": true, "lan": true},
	}
	topKeys := make([]string, 0, len(doc))
	for k := range doc {
		topKeys = append(topKeys, k)
	}
	sort.Strings(topKeys)

	var out []RepoFileIssue
	seenTop := make(map[string]string, len(topKeys))
	for _, k := range topKeys {
		low := strings.ToLower(k)
		if prev, dup := seenTop[low]; dup {
			out = append(out, RepoFileIssue{
				Key:     []string{k},
				Code:    "layer_key",
				Message: fmt.Sprintf("%s sets both %q and %q", rel, prev, k),
				Hint:    "Keep only lowercase [sandbox] and [network] tables in " + rel + ".",
			})
			continue
		}
		seenTop[low] = k
		allowedSub, ok := allowedTop[low]
		if !ok || k != low {
			out = append(out, RepoFileIssue{
				Key:           []string{k},
				Code:          "layer_key",
				Message:       fmt.Sprintf("%s may not contain [%s]", rel, k),
				ConfigMessage: fmt.Sprintf("%s may not contain [%s]; a repository file only narrows wall, preset and network rules", rel, k),
				Hint:          "Only [sandbox] (wall, preset) and [network] (allow, deny, unknown, lan) are allowed in " + rel + ".",
			})
			continue
		}
		sub, ok := doc[k].(map[string]any)
		if !ok {
			out = append(out, RepoFileIssue{
				Key:     []string{k},
				Code:    "wrong_type",
				Message: fmt.Sprintf("%s: %s must be a table", rel, k),
				Hint:    fmt.Sprintf("Write [%s] as a TOML table in %s.", k, rel),
			})
			continue
		}
		subKeys := make([]string, 0, len(sub))
		for sk := range sub {
			subKeys = append(subKeys, sk)
		}
		sort.Strings(subKeys)
		seenSub := make(map[string]string, len(subKeys))
		for _, sk := range subKeys {
			slow := strings.ToLower(sk)
			if prev, dup := seenSub[slow]; dup {
				out = append(out, RepoFileIssue{
					Key:     []string{k, sk},
					Code:    "layer_key",
					Message: fmt.Sprintf("%s sets both %q and %q in [%s]", rel, prev, sk, k),
					Hint:    fmt.Sprintf("Remove the duplicate key in [%s] in %s.", k, rel),
				})
				continue
			}
			seenSub[slow] = sk
			if !allowedSub[slow] || sk != slow {
				out = append(out, RepoFileIssue{
					Key:           []string{k, sk},
					Code:          "layer_key",
					Message:       fmt.Sprintf("%s may not set %s.%s", rel, k, sk),
					ConfigMessage: fmt.Sprintf("%s may not set %s.%s; a repository file only narrows wall, preset and network rules", rel, k, sk),
					Hint:          fmt.Sprintf("Remove %s.%s from %s; a repository file only narrows wall, preset, and network rules.", k, sk, rel),
				})
			}
		}
	}
	return out
}

func validateRepoFileValues(rel string, doc repoFileDoc) (ParsedRepoFile, []RepoFileIssue) {
	parsed := ParsedRepoFile{LAN: doc.Network.LAN}
	var out []RepoFileIssue

	if v := strings.TrimSpace(doc.Sandbox.Wall); v != "" {
		canon, _, err := api.ParseWallLevel(v)
		if err != nil {
			out = append(out, RepoFileIssue{
				Key:           []string{"sandbox", "wall"},
				Code:          "bad_value",
				Message:       fmt.Sprintf("%s has invalid sandbox.wall %q", rel, doc.Sandbox.Wall),
				ConfigMessage: fmt.Sprintf(`%s has invalid sandbox.wall %q (use "none", "process", "gvisor" or "microvm")`, rel, doc.Sandbox.Wall),
				Hint:          `Use "process", "gvisor" or "microvm" in sandbox.wall.`,
				RawValue:      v,
				Allowed:       []string{api.LevelNone, api.LevelProcess, api.LevelGVisor, api.LevelMicroVM},
			})
		} else {
			parsed.Wall = canon
		}
	}
	if v := strings.TrimSpace(doc.Sandbox.Preset); v != "" {
		p, err := api.ParseSandboxPreset(v)
		if err != nil {
			out = append(out, RepoFileIssue{
				Key:           []string{"sandbox", "preset"},
				Code:          "sandbox_preset_invalid",
				Message:       fmt.Sprintf("%s has invalid sandbox.preset %q", rel, doc.Sandbox.Preset),
				ConfigMessage: strings.TrimSuffix(api.SandboxPresetMessage(v), "."),
				Hint:          `Use "locked", "balanced" or "open" in sandbox.preset.`,
				RawValue:      v,
				Allowed:       []string{"locked", "balanced", "open"},
			})
		} else {
			parsed.Preset = p
		}
	}
	if v := strings.TrimSpace(doc.Network.Unknown); v != "" {
		u, err := api.ParseNetworkUnknown(v)
		if err != nil {
			out = append(out, RepoFileIssue{
				Key:           []string{"network", "unknown"},
				Code:          "network_unknown_invalid",
				Message:       fmt.Sprintf("%s has invalid network.unknown %q", rel, doc.Network.Unknown),
				ConfigMessage: strings.TrimSuffix(api.NetworkUnknownMessage(v), "."),
				Hint:          `Use "deny", "ask", "allow" or "classify" in network.unknown.`,
				RawValue:      v,
				Allowed:       []string{"ask", "deny", "allow", "classify"},
			})
		} else {
			parsed.Unknown = u
		}
	}

	var denyIssues, allowIssues []RepoFileIssue
	parsed.Deny, denyIssues = validateRepoFileRules(rel, "network.deny", []string{"network", "deny"}, doc.Network.Deny, true)
	parsed.Allow, allowIssues = validateRepoFileRules(rel, "network.allow", []string{"network", "allow"}, doc.Network.Allow, false)
	out = append(out, denyIssues...)
	out = append(out, allowIssues...)
	return parsed, out
}

func validateRepoFileRules(rel, field string, key, raw []string, isDeny bool) ([]string, []RepoFileIssue) {
	var cleanRules []string
	var out []RepoFileIssue
	for _, entry := range raw {
		clean := strings.TrimSpace(entry)
		if _, err := grant.ParseNetRule(clean, isDeny); err != nil {
			msg := strings.TrimSuffix(err.Error(), ".")
			if before, _, ok := strings.Cut(msg, ". Try: "); ok {
				msg = before
			}
			out = append(out, RepoFileIssue{
				Key:     key,
				Code:    "bad_value",
				Message: fmt.Sprintf("%s has invalid %s rule %q: %s", rel, field, entry, msg),
				Hint:    fmt.Sprintf("Fix %s in %s.", field, rel),
			})
			continue
		}
		if !slices.Contains(cleanRules, clean) {
			cleanRules = append(cleanRules, clean)
		}
	}
	return cleanRules, out
}

func repoFileTOMLIssue(rel string, err error) RepoFileIssue {
	var sme *tomlv2.StrictMissingError
	if errors.As(err, &sme) {
		return RepoFileIssue{
			Code:    "layer_key",
			Message: fmt.Sprintf("%s contains an unsupported setting: %s", rel, strings.TrimSpace(sme.Error())),
			Hint:    "Only [sandbox] (wall, preset) and [network] (allow, deny, unknown, lan) are allowed in " + rel + ".",
			Err:     err,
		}
	}
	var de *tomlv2.DecodeError
	if errors.As(err, &de) {
		msg := fmt.Sprintf("%s could not be parsed: %v", rel, err)
		if line, col := de.Position(); line > 0 {
			msg = fmt.Sprintf("%s has a TOML error at line %d, column %d: %s", rel, line, col, de.Error())
		}
		return RepoFileIssue{
			Key:     de.Key(),
			Code:    "toml_syntax",
			Message: msg,
			Hint:    "Fix the TOML syntax in " + rel + ".",
			Err:     err,
		}
	}
	return RepoFileIssue{
		Code:    "toml_syntax",
		Message: fmt.Sprintf("%s could not be parsed: %v", rel, err),
		Hint:    "Fix the TOML syntax in " + rel + ".",
		Err:     err,
	}
}
