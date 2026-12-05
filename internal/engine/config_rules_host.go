package engine

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/client"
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

// checkRepoSandboxFile validates .<name>/sandbox.toml in workDir when present
// using the shared repository sandbox-file parser in internal/sandbox,
// attaching TOML positions and typo suggestions (isolation spec 8.5, 18.2).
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
	ins, insErr := client.InspectTOML(rel, body, nil)
	if insErr != nil {
		return cf, []ConfigFinding{decodeErrorFinding(rel, insErr)}, true
	}
	_, issues := sandbox.ParseRepoFileBytes(rel, body)
	findings := make([]ConfigFinding, 0, len(issues))
	for _, iss := range issues {
		if iss.Err != nil {
			findings = append(findings, decodeErrorFinding(rel, iss.Err))
			continue
		}
		pos := ins.Pos(iss.Key...)
		msg := iss.ConfigMessage
		if msg == "" {
			msg = iss.Message
		}
		var sugg []string
		if len(iss.Allowed) > 0 {
			sugg = suggestStrings(iss.RawValue, iss.Allowed)
		}
		findings = append(findings, ConfigFinding{
			Path:        rel,
			Line:        pos.Line,
			Column:      pos.Column,
			Severity:    "error",
			Code:        iss.Code,
			Message:     msg,
			Suggestions: sugg,
		})
	}
	return cf, findings, true
}
