package engine

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strings"

	tomlv2 "github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

func hostRuleLayerFinding(abbrev string, pos client.ConfigPos, msg string) ConfigFinding {
	return ConfigFinding{
		Path:     abbrev,
		Line:     pos.Line,
		Column:   pos.Column,
		Severity: "error",
		Code:     "host_rule_layer",
		Message:  msg,
	}
}

func validateHostRuleValue(abbrev, ruleLabel string, raw any, pos client.ConfigPos) []ConfigFinding {
	if !client.HasHostRuleValue(raw) {
		return nil
	}
	_, _, err := client.ParseHostRule(raw)
	if err == nil {
		return nil
	}
	code := "bad_value"
	var hre *client.HostRuleError
	if errors.As(err, &hre) && hre.Code != "" {
		code = hre.Code
	}
	return []ConfigFinding{{
		Path:     abbrev,
		Line:     pos.Line,
		Column:   pos.Column,
		Severity: "error",
		Code:     code,
		Message:  fmt.Sprintf("the rule for %s has an invalid sandbox.host: %s", ruleLabel, err.Error()),
	}}
}

// validateHostRuleUnknownHosts checks every sandbox.host rule in [profiles.*]
// and [repos."..."] against the hosts saved in hosts.toml, reporting
// host_unknown for any host name that is not saved (isolation spec 18.2, 18.8).
func validateHostRuleUnknownHosts(abbrev string, s client.Settings, hosts []client.Host, ins *client.TOMLInspection) []ConfigFinding {
	saved := make(map[string]bool, len(hosts))
	known := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if h.Name != "" && !saved[h.Name] {
			saved[h.Name] = true
			known = append(known, h.Name)
		}
	}
	sort.Strings(known)

	out := checkLayerHostRefs(abbrev, "profiles", s.Profiles, saved, known, ins)
	out = append(out, checkLayerHostRefs(abbrev, "repos", s.Repos, saved, known, ins)...)
	return out
}

func checkLayerHostRefs(abbrev, section string, layers map[string]client.PolicyLayer, saved map[string]bool, known []string, ins *client.TOMLInspection) []ConfigFinding {
	if len(layers) == 0 {
		return nil
	}
	names := make([]string, 0, len(layers))
	for name := range layers {
		names = append(names, name)
	}
	sort.Strings(names)

	var out []ConfigFinding
	for _, name := range names {
		rule, ok, err := client.ParseHostRule(layers[name].Sandbox.Host)
		if err != nil || !ok || rule.Auto {
			continue
		}
		ruleLabel := name
		if section == "profiles" {
			ruleLabel = "profile " + name
		}
		pos := ins.Pos(section, name, "sandbox", "host")
		for _, hostName := range rule.Hosts {
			if saved[hostName] {
				continue
			}
			out = append(out, ConfigFinding{
				Path:        abbrev,
				Line:        pos.Line,
				Column:      pos.Column,
				Severity:    "error",
				Code:        "host_unknown",
				Message:     fmt.Sprintf("the rule for %s names %s, which is not a saved host", ruleLabel, hostName),
				Suggestions: suggestStrings(hostName, known),
			})
		}
	}
	return out
}

type repoSandboxFileDoc struct {
	Sandbox struct {
		Wall   string `toml:"wall"`
		Preset string `toml:"preset"`
	} `toml:"sandbox"`
	Network struct {
		Allow   []string `toml:"allow"`
		Deny    []string `toml:"deny"`
		Unknown string   `toml:"unknown"`
		LAN     *bool    `toml:"lan"`
	} `toml:"network"`
}

// checkRepoSandboxFile validates .<name>/sandbox.toml in workDir when present,
// reporting disallowed tables or keys (such as sandbox.host) with code
// layer_key and validating every value type and domain rule matching the host
// startup parser (isolation spec 8.5, 18.2).
func checkRepoSandboxFile(workDir string) (CheckedFile, []ConfigFinding, bool) {
	rel := sandbox.RepoFileRel()
	rf, err := sandbox.ReadRepoFile(workDir, workDir)
	if err != nil {
		return CheckedFile{Path: rel, Exists: true}, []ConfigFinding{{
			Path:     rel,
			Severity: "error",
			Code:     "unreadable",
			Message:  strings.TrimSuffix(err.Error(), "."),
		}}, true
	}
	if rf == nil {
		return CheckedFile{}, nil, false
	}
	cf := CheckedFile{Path: rel, Exists: true}
	body := bytes.TrimPrefix(rf.Bytes, []byte{0xef, 0xbb, 0xbf})
	var rawDoc map[string]any
	if err := tomlv2.Unmarshal(body, &rawDoc); err != nil {
		return cf, []ConfigFinding{decodeErrorFinding(rel, err)}, true
	}
	ins, insErr := client.InspectTOML(rel, body, nil)
	if insErr != nil {
		return cf, []ConfigFinding{decodeErrorFinding(rel, insErr)}, true
	}
	findings := validateRepoSandboxFileKeys(rel, rawDoc, ins)
	var doc repoSandboxFileDoc
	if err := tomlv2.Unmarshal(body, &doc); err != nil {
		findings = append(findings, decodeErrorFinding(rel, err))
		return cf, findings, true
	}
	findings = append(findings, validateRepoSandboxFileValues(rel, doc, ins)...)
	return cf, findings, true
}

func validateRepoSandboxFileValues(rel string, doc repoSandboxFileDoc, ins *client.TOMLInspection) []ConfigFinding {
	var out []ConfigFinding
	if v := strings.TrimSpace(doc.Sandbox.Wall); v != "" {
		if _, _, err := api.ParseWallLevel(v); err != nil {
			out = append(out, badValueFinding(rel, ins.Pos("sandbox", "wall"),
				fmt.Sprintf(`%s has invalid sandbox.wall %q (use "none", "process", "gvisor" or "microvm")`, rel, doc.Sandbox.Wall),
				suggestStrings(v, []string{"none", "process", "gvisor", "microvm"})))
		}
	}
	if v := strings.TrimSpace(doc.Sandbox.Preset); v != "" {
		if _, err := api.ParseSandboxPreset(v); err != nil {
			pos := ins.Pos("sandbox", "preset")
			out = append(out, ConfigFinding{
				Path:        rel,
				Line:        pos.Line,
				Column:      pos.Column,
				Severity:    "error",
				Code:        "sandbox_preset_invalid",
				Message:     strings.TrimSuffix(api.SandboxPresetMessage(v), "."),
				Suggestions: suggestStrings(v, []string{"locked", "balanced", "open"}),
			})
		}
	}
	if v := strings.TrimSpace(doc.Network.Unknown); v != "" {
		if _, err := api.ParseNetworkUnknown(v); err != nil {
			pos := ins.Pos("network", "unknown")
			out = append(out, ConfigFinding{
				Path:        rel,
				Line:        pos.Line,
				Column:      pos.Column,
				Severity:    "error",
				Code:        "network_unknown_invalid",
				Message:     strings.TrimSuffix(api.NetworkUnknownMessage(v), "."),
				Suggestions: suggestStrings(v, []string{"ask", "deny", "allow", "classify"}),
			})
		}
	}
	out = append(out, validateRepoSandboxNetRules(rel, "network.deny", doc.Network.Deny, true, ins.Pos("network", "deny"))...)
	out = append(out, validateRepoSandboxNetRules(rel, "network.allow", doc.Network.Allow, false, ins.Pos("network", "allow"))...)
	return out
}

func validateRepoSandboxNetRules(rel, field string, raw []string, isDeny bool, pos client.ConfigPos) []ConfigFinding {
	var out []ConfigFinding
	for _, entry := range raw {
		if _, err := grant.ParseNetRule(strings.TrimSpace(entry), isDeny); err != nil {
			msg := strings.TrimSuffix(err.Error(), ".")
			if before, _, ok := strings.Cut(msg, ". Try: "); ok {
				msg = before
			}
			out = append(out, badValueFinding(rel, pos, fmt.Sprintf("%s has invalid %s rule %q: %s", rel, field, entry, msg), nil))
		}
	}
	return out
}

func validateRepoSandboxFileKeys(rel string, doc map[string]any, ins *client.TOMLInspection) []ConfigFinding {
	allowedTop := map[string]map[string]bool{
		"sandbox": {"wall": true, "preset": true},
		"network": {"allow": true, "deny": true, "unknown": true, "lan": true},
	}
	topKeys := make([]string, 0, len(doc))
	for k := range doc {
		topKeys = append(topKeys, k)
	}
	sort.Strings(topKeys)
	var out []ConfigFinding
	for _, k := range topKeys {
		low := strings.ToLower(k)
		allowedSub, ok := allowedTop[low]
		if !ok || k != low {
			out = append(out, layerKeyFinding(rel, ins.Pos(k),
				fmt.Sprintf("%s may not contain [%s]; a repository file only narrows wall, preset and network rules", rel, k)))
			continue
		}
		sub, ok := doc[k].(map[string]any)
		if !ok {
			out = append(out, ConfigFinding{
				Path:     rel,
				Line:     ins.Pos(k).Line,
				Column:   ins.Pos(k).Column,
				Severity: "error",
				Code:     "wrong_type",
				Message:  fmt.Sprintf("%s: %s must be a table", rel, k),
			})
			continue
		}
		subKeys := make([]string, 0, len(sub))
		for sk := range sub {
			subKeys = append(subKeys, sk)
		}
		sort.Strings(subKeys)
		for _, sk := range subKeys {
			slow := strings.ToLower(sk)
			if !allowedSub[slow] || sk != slow {
				out = append(out, layerKeyFinding(rel, ins.Pos(k, sk),
					fmt.Sprintf("%s may not set %s.%s; a repository file only narrows wall, preset and network rules", rel, k, sk)))
			}
		}
	}
	return out
}
