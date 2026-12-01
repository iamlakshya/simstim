package engine

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/supply/sigstore"
)

func validateSandboxSettings(abbrev string, s client.Settings, ins *client.TOMLInspection, expandTilde func(string) string) []ConfigFinding {
	var out []ConfigFinding
	addBad := func(pos client.ConfigPos, msg string) {
		out = append(out, ConfigFinding{
			Path:     abbrev,
			Line:     pos.Line,
			Column:   pos.Column,
			Severity: "error",
			Code:     "bad_value",
			Message:  msg,
		})
	}
	sb := s.Sandbox
	if sb.Wall != "" {
		if _, err := client.ParseWallSetting(sb.Wall); err != nil {
			pos := ins.Pos("sandbox", "wall")
			out = append(out, ConfigFinding{
				Path:        abbrev,
				Line:        pos.Line,
				Column:      pos.Column,
				Severity:    "error",
				Code:        "bad_value",
				Message:     fmt.Sprintf(`sandbox.wall must be "auto", "none", "process", "gvisor" or "microvm", not %q`, sb.Wall),
				Suggestions: suggestStrings(sb.Wall, []string{"auto", "none", "process", "gvisor", "microvm"}),
			})
		}
	}
	if sb.Paste != "" && sb.Paste != "images-and-pdf" && sb.Paste != "any" {
		pos := ins.Pos("sandbox", "paste")
		out = append(out, ConfigFinding{
			Path:        abbrev,
			Line:        pos.Line,
			Column:      pos.Column,
			Severity:    "error",
			Code:        "bad_value",
			Message:     fmt.Sprintf(`sandbox.paste must be "images-and-pdf" or "any", not %q`, sb.Paste),
			Suggestions: suggestStrings(sb.Paste, []string{"images-and-pdf", "any"}),
		})
	}
	out = append(out, validateMirrorPrivateSetting(abbrev, ins.Pos("sandbox", "mirror_private"), "sandbox.mirror_private", sb.MirrorPrivate)...)
	out = append(out, validateSandboxSizeFields(abbrev, s, ins)...)
	out = append(out, validateSandboxEnv(abbrev, s, ins)...)
	if len(sb.CopyIn) > 0 {
		if _, err := client.ParseCopyInSpecs(sb.CopyIn, ""); err != nil {
			addBad(ins.Pos("sandbox", "copy_in"), "sandbox.copy_in: "+err.Error())
		}
	}
	if len(sb.SSHKeys) > 0 {
		out = append(out, validateSSHKeyList(abbrev, ins.Pos("sandbox", "ssh_keys"), "sandbox.ssh_keys", sb.SSHKeys, s.Secrets, true)...)
	}
	out = append(out, validateSandboxImagePolicy(abbrev, sb.ImagePolicy, ins, expandTilde)...)
	return out
}

func validateSandboxImagePolicy(abbrev string, ip client.ImagePolicySettings, ins *client.TOMLInspection, expandTilde func(string) string) []ConfigFinding {
	var out []ConfigFinding
	addErr := func(key, msg string) {
		pos := ins.Pos("sandbox", "image_policy", key)
		out = append(out, ConfigFinding{
			Path:     abbrev,
			Line:     pos.Line,
			Column:   pos.Column,
			Severity: "error",
			Code:     "bad_value",
			Message:  msg,
		})
	}
	id := strings.TrimSpace(ip.Identity)
	iss := strings.TrimSpace(ip.Issuer)
	trPath := strings.TrimSpace(ip.TrustedRoot)

	if id != "" && iss == "" {
		addErr("identity", "sandbox.image_policy.identity requires sandbox.image_policy.issuer")
	}
	if iss != "" && id == "" {
		addErr("issuer", "sandbox.image_policy.issuer requires sandbox.image_policy.identity")
	}
	if strings.ContainsAny(id, "\x00\r\n") {
		addErr("identity", "sandbox.image_policy.identity must not contain control characters")
	}
	if iss != "" {
		if strings.ContainsAny(iss, "\x00\r\n \t") {
			addErr("issuer", "sandbox.image_policy.issuer must not contain whitespace or control characters")
		} else if u, err := url.Parse(iss); err != nil || u.Scheme != "https" || u.Host == "" {
			addErr("issuer", fmt.Sprintf("sandbox.image_policy.issuer must be an https:// URL, not %q", iss))
		}
	}
	if trPath != "" {
		expanded := expandTilde(trPath)
		if _, _, err := sigstore.LoadTrustedRoot(expanded); err != nil {
			addErr("trusted_root", "sandbox.image_policy.trusted_root: "+err.Error())
		}
		if id == "" && iss == "" {
			pos := ins.Pos("sandbox", "image_policy", "trusted_root")
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "warning",
				Code:     "image_policy_inactive",
				Message:  "sandbox.image_policy.trusted_root has no effect until both identity and issuer are set",
			})
		}
	}
	return out
}

func validateSandboxSizeFields(abbrev string, s client.Settings, ins *client.TOMLInspection) []ConfigFinding {
	var out []ConfigFinding
	addBad := func(pos client.ConfigPos, msg string) {
		out = append(out, ConfigFinding{
			Path:     abbrev,
			Line:     pos.Line,
			Column:   pos.Column,
			Severity: "error",
			Code:     "bad_value",
			Message:  msg,
		})
	}
	sb := s.Sandbox
	if sb.CPUs < 0 {
		addBad(ins.Pos("sandbox", "cpus"), fmt.Sprintf("sandbox.cpus must be positive, not %d", sb.CPUs))
	}
	if sb.Memory != "" {
		if _, err := api.ParseMemoryMax(sb.Memory); err != nil {
			addBad(ins.Pos("sandbox", "memory"), "sandbox.memory: "+err.Error())
		}
	}
	if sb.DiskMax != "" {
		if _, err := api.ParseByteSize(sb.DiskMax, 1<<20); err != nil {
			addBad(ins.Pos("sandbox", "disk_max"), "sandbox.disk_max: "+err.Error())
		}
	}
	if sb.Checkpoints != nil {
		if err := api.CheckCheckpoints(*sb.Checkpoints); err != nil {
			addBad(ins.Pos("sandbox", "checkpoints"), "sandbox.checkpoints: "+err.Error())
		}
	}
	if sb.IdleStop != "" {
		if err := client.CheckIdleStop(sb.IdleStop); err != nil {
			addBad(ins.Pos("sandbox", "idle_stop"), "sandbox.idle_stop: "+err.Error())
		}
	}
	if sb.CopyMax != "" {
		if _, err := api.ParseByteSize(sb.CopyMax, 1<<10); err != nil {
			addBad(ins.Pos("sandbox", "copy_max"), "sandbox.copy_max: "+err.Error())
		}
	}
	if sb.SeedMax != "" {
		if _, err := api.ParseByteSize(sb.SeedMax, 1<<20); err != nil {
			addBad(ins.Pos("sandbox", "seed_max"), "sandbox.seed_max: "+err.Error())
		}
	}
	if sb.MaxRun != "" {
		if _, err := api.ParseRunDuration(sb.MaxRun); err != nil {
			addBad(ins.Pos("sandbox", "max_run"), "sandbox.max_run: "+err.Error())
		}
	}
	return out
}

func validateSandboxEnv(abbrev string, s client.Settings, ins *client.TOMLInspection) []ConfigFinding {
	var out []ConfigFinding
	names := make([]string, 0, len(s.Sandbox.Env))
	for k := range s.Sandbox.Env {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		pos := ins.Pos("sandbox", "env", k)
		if !client.ValidEnvName(k) {
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "bad_value",
				Message:  fmt.Sprintf("%q is not a valid environment variable name in [sandbox.env]", k),
			})
			continue
		}
		if _, isSecret := s.Secrets[k]; isSecret {
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "bad_value",
				Message:  fmt.Sprintf("%q is in [secrets] and cannot be set in [sandbox.env]", k),
			})
		}
	}
	return out
}

func validateHostSandbox(abbrev string, idx int, h client.Host, secrets map[string]any, ins *client.TOMLInspection) []ConfigFinding {
	if h.Sandbox == nil {
		return nil
	}
	var out []ConfigFinding
	label := hostLabel(h, idx)
	addBad := func(pos client.ConfigPos, msg string) {
		out = append(out, ConfigFinding{
			Path:     abbrev,
			Line:     pos.Line,
			Column:   pos.Column,
			Severity: "error",
			Code:     "bad_value",
			Message:  msg,
		})
	}
	sb := h.Sandbox
	if sb.Wall != "" {
		if _, err := client.ParseWallSetting(sb.Wall); err != nil {
			pos := ins.HostPos(idx, "sandbox", "wall")
			out = append(out, ConfigFinding{
				Path:        abbrev,
				Line:        pos.Line,
				Column:      pos.Column,
				Severity:    "error",
				Code:        "bad_value",
				Message:     fmt.Sprintf(`host %q sandbox.wall must be "auto", "none", "process", "gvisor" or "microvm", not %q`, label, sb.Wall),
				Suggestions: suggestStrings(sb.Wall, []string{"auto", "none", "process", "gvisor", "microvm"}),
			})
		}
	}
	if sb.CPUs < 0 {
		addBad(ins.HostPos(idx, "sandbox", "cpus"), fmt.Sprintf("host %q sandbox.cpus must be positive, not %d", label, sb.CPUs))
	}
	if sb.Memory != "" {
		if _, err := api.ParseMemoryMax(sb.Memory); err != nil {
			addBad(ins.HostPos(idx, "sandbox", "memory"), fmt.Sprintf("host %q sandbox.memory: %s", label, err.Error()))
		}
	}
	if sb.DiskMax != "" {
		if _, err := api.ParseByteSize(sb.DiskMax, 1<<20); err != nil {
			addBad(ins.HostPos(idx, "sandbox", "disk_max"), fmt.Sprintf("host %q sandbox.disk_max: %s", label, err.Error()))
		}
	}
	if sb.Checkpoints != nil {
		if err := api.CheckCheckpoints(*sb.Checkpoints); err != nil {
			addBad(ins.HostPos(idx, "sandbox", "checkpoints"), fmt.Sprintf("host %q sandbox.checkpoints: %s", label, err.Error()))
		}
	}
	if sb.IdleStop != "" {
		if err := client.CheckIdleStop(sb.IdleStop); err != nil {
			addBad(ins.HostPos(idx, "sandbox", "idle_stop"), fmt.Sprintf("host %q sandbox.idle_stop: %s", label, err.Error()))
		}
	}
	if sb.MaxRun != "" {
		if _, err := api.ParseRunDuration(sb.MaxRun); err != nil {
			addBad(ins.HostPos(idx, "sandbox", "max_run"), fmt.Sprintf("host %q sandbox.max_run: %s", label, err.Error()))
		}
	}
	out = append(out, validateMirrorPrivateSetting(abbrev, ins.HostPos(idx, "sandbox", "mirror_private"), fmt.Sprintf("host %q sandbox.mirror_private", label), sb.MirrorPrivate)...)
	names := make([]string, 0, len(sb.Env))
	for k := range sb.Env {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		if !client.ValidEnvName(k) {
			addBad(ins.HostPos(idx, "sandbox", "env", k),
				fmt.Sprintf("host %q sandbox.env has invalid variable name %q", label, k))
		}
	}
	if len(sb.CopyIn) > 0 {
		if _, err := client.ParseCopyInSpecs(sb.CopyIn, ""); err != nil {
			addBad(ins.HostPos(idx, "sandbox", "copy_in"), fmt.Sprintf("host %q sandbox.copy_in: %s", label, err.Error()))
		}
	}
	if len(sb.SSHKeys) > 0 {
		out = append(out, validateSSHKeyList(abbrev, ins.HostPos(idx, "sandbox", "ssh_keys"), fmt.Sprintf("host %q sandbox.ssh_keys", label), sb.SSHKeys, secrets, secrets != nil)...)
	}
	return out
}

func validateMirrorPrivateSetting(abbrev string, pos client.ConfigPos, field, raw string) []ConfigFinding {
	if raw == "" {
		return nil
	}
	if _, err := api.ParseMirrorPrivate(raw); err == nil {
		return nil
	}
	return []ConfigFinding{{
		Path:        abbrev,
		Line:        pos.Line,
		Column:      pos.Column,
		Severity:    "error",
		Code:        "bad_value",
		Message:     fmt.Sprintf(`%s must be "skip" or "refuse", not %q`, field, raw),
		Suggestions: suggestStrings(raw, []string{api.MirrorPrivateSkip, api.MirrorPrivateRefuse}),
	}}
}

func validateSSHKeyList(abbrev string, pos client.ConfigPos, label string, entries []string, secrets map[string]any, checkSecrets bool) []ConfigFinding {
	var out []ConfigFinding
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		drop := strings.HasPrefix(s, "!")
		if drop {
			s = strings.TrimSpace(strings.TrimPrefix(s, "!"))
		}
		if !client.ValidSecretName(s) {
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "bad_value",
				Message:  fmt.Sprintf("%s has invalid SSH key name %q", label, raw),
			})
			continue
		}
		if drop || !checkSecrets {
			continue
		}
		entry, ok := secrets[s]
		if !ok {
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "bad_value",
				Message:  fmt.Sprintf("%s names unknown secret %q", label, s),
			})
			continue
		}
		cfg, err := client.ParseSecretConfig(s, entry)
		if err != nil {
			// Already reported by validateSecrets.
			continue
		}
		if cfg.Kind != client.SecretKindSSHKey {
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "ssh_key_kind",
				Message:  s + " is not an SSH key secret",
			})
		}
	}
	return out
}

func validateHostPrepared(abbrev string, idx int, h client.Host, ins *client.TOMLInspection) []ConfigFinding {
	if h.Prepared == nil {
		return nil
	}
	var out []ConfigFinding
	label := hostLabel(h, idx)
	validLevel := func(v string) bool {
		switch v {
		case "", "none", "process", "gvisor", "microvm":
			return true
		default:
			return false
		}
	}
	if v := h.Prepared.Level; !validLevel(v) {
		pos := ins.HostPos(idx, "prepared", "level")
		out = append(out, ConfigFinding{
			Path:        abbrev,
			Line:        pos.Line,
			Column:      pos.Column,
			Severity:    "error",
			Code:        "bad_value",
			Message:     fmt.Sprintf(`host %q prepared.level must be "none", "process", "gvisor" or "microvm", not %q`, label, v),
			Suggestions: suggestStrings(v, []string{"none", "process", "gvisor", "microvm"}),
		})
	}
	if v := h.Prepared.LevelAfterRoot; !validLevel(v) {
		pos := ins.HostPos(idx, "prepared", "level_after_root")
		out = append(out, ConfigFinding{
			Path:        abbrev,
			Line:        pos.Line,
			Column:      pos.Column,
			Severity:    "error",
			Code:        "bad_value",
			Message:     fmt.Sprintf(`host %q prepared.level_after_root must be "none", "process", "gvisor" or "microvm", not %q`, label, v),
			Suggestions: suggestStrings(v, []string{"none", "process", "gvisor", "microvm"}),
		})
	}
	if h.Prepared.MemTotal < 0 {
		pos := ins.HostPos(idx, "prepared", "mem_total")
		out = append(out, ConfigFinding{
			Path:     abbrev,
			Line:     pos.Line,
			Column:   pos.Column,
			Severity: "error",
			Code:     "bad_value",
			Message:  fmt.Sprintf("host %q prepared.mem_total must not be negative", label),
		})
	}
	return out
}
