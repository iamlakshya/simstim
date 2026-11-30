package cli

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strings"

	tomlv2 "github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

func hostRuleLayerFinding(abbrev string, pos client.ConfigPos, msg string) configFinding {
	return configFinding{
		Path:     abbrev,
		Line:     pos.Line,
		Column:   pos.Column,
		Severity: "error",
		Code:     "host_rule_layer",
		Message:  msg,
	}
}

func validateHostRuleValue(abbrev, ruleLabel string, raw any, pos client.ConfigPos) []configFinding {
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
	return []configFinding{{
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
func validateHostRuleUnknownHosts(abbrev string, s client.Settings, hosts []client.Host, ins *client.TOMLInspection) []configFinding {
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

func checkLayerHostRefs(abbrev, section string, layers map[string]client.PolicyLayer, saved map[string]bool, known []string, ins *client.TOMLInspection) []configFinding {
	if len(layers) == 0 {
		return nil
	}
	names := make([]string, 0, len(layers))
	for name := range layers {
		names = append(names, name)
	}
	sort.Strings(names)

	var out []configFinding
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
			out = append(out, configFinding{
				Path:        abbrev,
				Line:        pos.Line,
				Column:      pos.Column,
				Severity:    "error",
				Code:        "host_unknown",
				Message:     fmt.Sprintf("the rule for %s names %s, which is not a saved host", ruleLabel, hostName),
				Suggestions: suggestFromStrings(hostName, known),
			})
		}
	}
	return out
}

// checkCurrentRepoSandboxFile validates .<name>/sandbox.toml in the current
// folder when present, reporting disallowed tables or keys (such as
// sandbox.host) with code layer_key (isolation spec 8.5, 18.2).
func checkCurrentRepoSandboxFile() (checkedFile, []configFinding, bool) {
	rel := sandbox.RepoFileRel()
	rf, err := sandbox.ReadRepoFile(".", ".")
	if err != nil {
		return checkedFile{Path: rel, Exists: true}, []configFinding{{
			Path:     rel,
			Severity: "error",
			Code:     "unreadable",
			Message:  strings.TrimSuffix(err.Error(), "."),
		}}, true
	}
	if rf == nil {
		return checkedFile{}, nil, false
	}
	cf := checkedFile{Path: rel, Exists: true}
	body := bytes.TrimPrefix(rf.Bytes, []byte{0xef, 0xbb, 0xbf})
	var rawDoc map[string]any
	if err := tomlv2.Unmarshal(body, &rawDoc); err != nil {
		return cf, []configFinding{decodeErrorFinding(rel, err)}, true
	}
	ins, insErr := client.InspectTOML(rel, body, nil)
	if insErr != nil {
		return cf, []configFinding{decodeErrorFinding(rel, insErr)}, true
	}
	return cf, validateRepoSandboxFileKeys(rel, rawDoc, ins), true
}

func validateRepoSandboxFileKeys(rel string, doc map[string]any, ins *client.TOMLInspection) []configFinding {
	allowedTop := map[string]map[string]bool{
		"sandbox": {"wall": true, "preset": true},
		"network": {"allow": true, "deny": true, "unknown": true, "lan": true},
	}
	topKeys := make([]string, 0, len(doc))
	for k := range doc {
		topKeys = append(topKeys, k)
	}
	sort.Strings(topKeys)
	var out []configFinding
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
			out = append(out, configFinding{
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
