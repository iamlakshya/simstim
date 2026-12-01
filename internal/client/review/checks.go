package review

import (
	"bytes"
	"encoding/json"
	"sort"

	"github.com/iamlakshya/simstim/internal/api"
)

// CheckHiddenText reports whether data contains hidden Unicode characters:
// bidirectional controls, zero-width or format characters, variation
// selectors, or Unicode tag / default-ignorable code points (spec 7.1).
func CheckHiddenText(data []byte) bool {
	for _, r := range string(data) {
		if r == '\t' || r == '\n' || r == '\r' {
			continue
		}
		if api.HiddenFormatRune(r) {
			return true
		}
	}
	return false
}

// CheckGitmodulesCR reports whether .gitmodules content holds a carriage return
// (CVE-2025-48384), which must always be refused.
func CheckGitmodulesCR(data []byte) bool {
	return bytes.IndexByte(data, '\r') >= 0
}

// CheckPackageJSONScripts reports whether package.json changed its "scripts"
// section between oldData and newData (or defines scripts when oldData is nil).
func CheckPackageJSONScripts(oldData, newData []byte) bool {
	oldScripts := extractScripts(oldData)
	newScripts := extractScripts(newData)
	if len(newScripts) == 0 && len(oldScripts) == 0 {
		return false
	}
	return !bytes.Equal(oldScripts, newScripts)
}

func extractScripts(data []byte) []byte {
	if len(data) == 0 {
		return nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil {
		// Unparseable package.json: fail closed and flag it.
		return data
	}
	raw, ok := obj["scripts"]
	if !ok {
		return nil
	}
	var canonical any
	if err := json.Unmarshal(raw, &canonical); err != nil {
		return raw
	}
	out, err := json.Marshal(canonical)
	if err != nil {
		return raw
	}
	return out
}

// checkAddedSecrets scans added lines for known secret values and session
// sentinels. Findings never include any secret value.
func checkAddedSecrets(filePath string, added []byte, opts Options, res *Result) {
	if len(added) == 0 {
		return
	}
	if opts.SentinelPrefix != "" && bytes.Contains(added, []byte(opts.SentinelPrefix)) {
		res.Findings = append(res.Findings, Finding{
			Path:     filePath,
			Category: "secrets",
			Detail:   "contains a session sentinel",
		})
	}
	if len(opts.Secrets) == 0 {
		return
	}
	names := make([]string, 0, len(opts.Secrets))
	for name := range opts.Secrets {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		val := opts.Secrets[name]
		if len(val) < 4 {
			continue
		}
		if bytes.Contains(added, []byte(val)) {
			res.Findings = append(res.Findings, Finding{
				Path:     filePath,
				Category: "secrets",
				Detail:   "contains secret " + name,
			})
		}
	}
}
