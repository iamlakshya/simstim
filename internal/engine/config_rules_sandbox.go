package engine

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/sandbox"
	"github.com/iamlakshya/simstim/internal/supply/sigstore"
)

// sandboxLayerFields holds the common sandbox settings shared by top-level
// [sandbox], [host.sandbox], [profiles.*.sandbox] and [repos.*.sandbox] so one
// validator enforces every rule consistently across all layers.
type sandboxLayerFields struct {
	Wall            string
	Preset          string
	Paste           string
	PackageManagers string
	System          string
	CPUs            int
	Memory          string
	DiskMax         string
	Checkpoints     *int
	IdleStop        string
	CopyMax         string
	SeedMax         string
	PullMax         string
	CPMax           string
	MaxRun          string
	MirrorPrivate   string
	Shell           string
	Keep            []string
	Caches          []string
	CopyIn          []string
	Env             map[string]string
	SSHKeys         []string
}

func validateSandboxSettings(abbrev string, s client.Settings, ins *client.TOMLInspection, expandTilde func(string) string) []ConfigFinding {
	sb := s.Sandbox
	fields := sandboxLayerFields{
		Wall:            sb.Wall,
		Preset:          sb.Preset,
		Paste:           sb.Paste,
		PackageManagers: sb.PackageManagers,
		System:          sb.System,
		CPUs:            sb.CPUs,
		Memory:          sb.Memory,
		DiskMax:         sb.DiskMax,
		Checkpoints:     sb.Checkpoints,
		IdleStop:        sb.IdleStop,
		CopyMax:         sb.CopyMax,
		SeedMax:         sb.SeedMax,
		PullMax:         sb.PullMax,
		CPMax:           sb.CPMax,
		MaxRun:          sb.MaxRun,
		MirrorPrivate:   sb.MirrorPrivate,
		Shell:           sb.Shell,
		Keep:            sb.Keep,
		Caches:          sb.Caches,
		CopyIn:          sb.CopyIn,
		Env:             sb.Env,
		SSHKeys:         sb.SSHKeys,
	}
	out := validateSandboxLayerFields(abbrev, "sandbox", fields, s.Secrets, true, func(keys ...string) client.ConfigPos {
		return ins.Pos(append([]string{"sandbox"}, keys...)...)
	})
	out = append(out, validateSandboxImagePolicy(abbrev, sb.ImagePolicy, ins, expandTilde)...)
	return out
}

func validateHostSandbox(abbrev string, idx int, h client.Host, secrets map[string]any, checkSecrets bool, ins *client.TOMLInspection) []ConfigFinding {
	if h.Sandbox == nil {
		return nil
	}
	sb := h.Sandbox
	fields := sandboxLayerFields{
		Wall:            sb.Wall,
		Preset:          sb.Preset,
		Paste:           sb.Paste,
		PackageManagers: sb.PackageManagers,
		System:          sb.System,
		CPUs:            sb.CPUs,
		Memory:          sb.Memory,
		DiskMax:         sb.DiskMax,
		Checkpoints:     sb.Checkpoints,
		IdleStop:        sb.IdleStop,
		CopyMax:         sb.CopyMax,
		SeedMax:         sb.SeedMax,
		PullMax:         sb.PullMax,
		CPMax:           sb.CPMax,
		MaxRun:          sb.MaxRun,
		MirrorPrivate:   sb.MirrorPrivate,
		Shell:           sb.Shell,
		Keep:            sb.Keep,
		Caches:          sb.Caches,
		CopyIn:          sb.CopyIn,
		Env:             sb.Env,
		SSHKeys:         sb.SSHKeys,
	}
	label := fmt.Sprintf("host %q sandbox", hostLabel(h, idx))
	return validateSandboxLayerFields(abbrev, label, fields, secrets, checkSecrets, func(keys ...string) client.ConfigPos {
		return ins.HostPos(idx, append([]string{"sandbox"}, keys...)...)
	})
}

func validatePolicyLayerSandbox(abbrev, label string, sb client.PolicySandbox, secrets map[string]any, ins *client.TOMLInspection, path []string) []ConfigFinding {
	fields := sandboxLayerFields{
		Wall:            sb.Wall,
		Preset:          sb.Preset,
		Paste:           sb.Paste,
		PackageManagers: sb.PackageManagers,
		System:          sb.System,
		CPUs:            sb.CPUs,
		Memory:          sb.Memory,
		DiskMax:         sb.DiskMax,
		Checkpoints:     sb.Checkpoints,
		IdleStop:        sb.IdleStop,
		CopyMax:         sb.CopyMax,
		SeedMax:         sb.SeedMax,
		PullMax:         sb.PullMax,
		CPMax:           sb.CPMax,
		MaxRun:          sb.MaxRun,
		Shell:           sb.Shell,
		Keep:            sb.Keep,
		Caches:          sb.Caches,
		CopyIn:          sb.CopyIn,
		Env:             sb.Env,
		SSHKeys:         sb.SSHKeys,
	}
	return validateSandboxLayerFields(abbrev, label, fields, secrets, true, func(keys ...string) client.ConfigPos {
		p := append(append([]string(nil), path...), keys...)
		return ins.Pos(p...)
	})
}

func validateSandboxLayerFields(
	abbrev, label string,
	sb sandboxLayerFields,
	secrets map[string]any,
	checkSecrets bool,
	posFor func(keys ...string) client.ConfigPos,
) []ConfigFinding {
	var out []ConfigFinding
	if sb.Wall != "" {
		if _, err := client.ParseWallSetting(sb.Wall); err != nil {
			out = append(out, badValueFinding(abbrev, posFor("wall"),
				fmt.Sprintf(`%s.wall must be "auto", "none", "process", "gvisor" or "microvm", not %q`, label, sb.Wall),
				suggestStrings(sb.Wall, []string{"auto", "none", "process", "gvisor", "microvm"})))
		}
	}
	if sb.Preset != "" {
		if _, err := api.ParseSandboxPreset(sb.Preset); err != nil {
			pos := posFor("preset")
			out = append(out, ConfigFinding{
				Path:        abbrev,
				Line:        pos.Line,
				Column:      pos.Column,
				Severity:    "error",
				Code:        "sandbox_preset_invalid",
				Message:     strings.TrimSuffix(api.SandboxPresetMessage(sb.Preset), "."),
				Suggestions: suggestStrings(sb.Preset, []string{"locked", "balanced", "open"}),
			})
		}
	}
	if sb.Paste != "" && sb.Paste != "images-and-pdf" && sb.Paste != "any" {
		out = append(out, badValueFinding(abbrev, posFor("paste"),
			fmt.Sprintf(`%s.paste must be "images-and-pdf" or "any", not %q`, label, sb.Paste),
			suggestStrings(sb.Paste, []string{"images-and-pdf", "any"})))
	}
	if sb.PackageManagers != "" {
		if _, err := api.ParsePackageManagers(sb.PackageManagers); err != nil {
			pos := posFor("package_managers")
			out = append(out, ConfigFinding{
				Path:        abbrev,
				Line:        pos.Line,
				Column:      pos.Column,
				Severity:    "error",
				Code:        "package_level_invalid",
				Message:     strings.TrimSuffix(api.PackageLevelMessage(sb.PackageManagers), "."),
				Suggestions: suggestStrings(sb.PackageManagers, []string{api.PackageLevelGuarded, api.PackageLevelStrict, api.PackageLevelOff}),
			})
		}
	}
	if sb.System != "" {
		if _, err := api.ParseSandboxSystem(sb.System); err != nil {
			pos := posFor("system")
			out = append(out, ConfigFinding{
				Path:        abbrev,
				Line:        pos.Line,
				Column:      pos.Column,
				Severity:    "error",
				Code:        "system_invalid",
				Message:     strings.TrimSuffix(api.SandboxSystemMessage(sb.System), "."),
				Suggestions: suggestStrings(sb.System, []string{api.SandboxSystemReset, api.SandboxSystemKeep}),
			})
		}
	}
	out = append(out, validateSandboxSizes(abbrev, label, sb, posFor)...)
	out = append(out, validateMirrorPrivateSetting(abbrev, posFor("mirror_private"), label+".mirror_private", sb.MirrorPrivate)...)
	if sb.Shell != "" && (strings.TrimSpace(sb.Shell) == "" || strings.ContainsAny(sb.Shell, "\x00\r\n")) {
		out = append(out, badValueFinding(abbrev, posFor("shell"),
			label+".shell must be a shell path or command name without control characters", nil))
	}
	for _, rel := range sb.Keep {
		if _, err := sandbox.CheckKeepPath(rel); err != nil {
			pos := posFor("keep")
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     api.KeepRefusedCode,
				Message:  err.Error(),
			})
		}
	}
	out = append(out, validateSandboxCaches(abbrev, sb.Caches, posFor("caches"), label+".caches")...)
	out = append(out, validateSandboxEnvMap(abbrev, label, sb.Env, secrets, checkSecrets, posFor)...)
	if len(sb.CopyIn) > 0 {
		if _, err := client.ParseCopyInSpecs(sb.CopyIn, ""); err != nil {
			out = append(out, badValueFinding(abbrev, posFor("copy_in"), label+".copy_in: "+err.Error(), nil))
		}
	}
	if len(sb.SSHKeys) > 0 {
		out = append(out, validateSSHKeyList(abbrev, posFor("ssh_keys"), label+".ssh_keys", sb.SSHKeys, secrets, checkSecrets)...)
	}
	return out
}

func validateSandboxSizes(abbrev, label string, sb sandboxLayerFields, posFor func(keys ...string) client.ConfigPos) []ConfigFinding {
	var out []ConfigFinding
	if sb.CPUs < 0 {
		out = append(out, badValueFinding(abbrev, posFor("cpus"), fmt.Sprintf("%s.cpus must be positive, not %d", label, sb.CPUs), nil))
	}
	if sb.Memory != "" {
		if _, err := api.ParseMemoryMax(sb.Memory); err != nil {
			out = append(out, badValueFinding(abbrev, posFor("memory"), label+".memory: "+err.Error(), nil))
		}
	}
	if sb.DiskMax != "" {
		if _, err := api.ParseByteSize(sb.DiskMax, 1<<20); err != nil {
			out = append(out, badValueFinding(abbrev, posFor("disk_max"), label+".disk_max: "+err.Error(), nil))
		}
	}
	if sb.Checkpoints != nil {
		if err := api.CheckCheckpoints(*sb.Checkpoints); err != nil {
			out = append(out, badValueFinding(abbrev, posFor("checkpoints"), label+".checkpoints: "+err.Error(), nil))
		}
	}
	if sb.IdleStop != "" {
		if err := client.CheckIdleStop(sb.IdleStop); err != nil {
			out = append(out, badValueFinding(abbrev, posFor("idle_stop"), label+".idle_stop: "+err.Error(), nil))
		}
	}
	if sb.CopyMax != "" {
		if _, err := api.ParseByteSize(sb.CopyMax, 1<<10); err != nil {
			out = append(out, badValueFinding(abbrev, posFor("copy_max"), label+".copy_max: "+err.Error(), nil))
		}
	}
	if sb.SeedMax != "" {
		if _, err := api.ParseByteSize(sb.SeedMax, 1<<20); err != nil {
			out = append(out, badValueFinding(abbrev, posFor("seed_max"), label+".seed_max: "+err.Error(), nil))
		}
	}
	if sb.PullMax != "" {
		if _, _, err := api.ParsePullMax(sb.PullMax); err != nil {
			pos := posFor("pull_max")
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "pull_max_invalid",
				Message:  strings.TrimSuffix(api.PullMaxMessage(sb.PullMax), "."),
			})
		}
	}
	if sb.CPMax != "" {
		if _, _, err := api.ParseCPMax(sb.CPMax); err != nil {
			pos := posFor("cp_max")
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "cp_max_invalid",
				Message:  strings.TrimSuffix(api.CPMaxMessage(sb.CPMax), "."),
			})
		}
	}
	if sb.MaxRun != "" {
		if _, err := api.ParseRunDuration(sb.MaxRun); err != nil {
			out = append(out, badValueFinding(abbrev, posFor("max_run"), label+".max_run: "+err.Error(), nil))
		}
	}
	return out
}

func validateSandboxEnvMap(
	abbrev, label string,
	env map[string]string,
	secrets map[string]any,
	checkSecrets bool,
	posFor func(keys ...string) client.ConfigPos,
) []ConfigFinding {
	if len(env) == 0 {
		return nil
	}
	names := make([]string, 0, len(env))
	for k := range env {
		names = append(names, k)
	}
	sort.Strings(names)
	var out []ConfigFinding
	for _, k := range names {
		pos := posFor("env", k)
		if !client.ValidEnvName(k) {
			out = append(out, badValueFinding(abbrev, pos, fmt.Sprintf("%q is not a valid environment variable name in [%s.env]", k, label), nil))
			continue
		}
		if checkSecrets {
			if _, isSecret := secrets[k]; isSecret {
				out = append(out, badValueFinding(abbrev, pos, fmt.Sprintf("%q is in [secrets] and cannot be set in [%s.env]", k, label), nil))
			}
		}
	}
	return out
}

func validateSandboxCaches(abbrev string, rules []string, pos client.ConfigPos, label string) []ConfigFinding {
	if len(rules) == 0 {
		return nil
	}
	var out []ConfigFinding
	for _, rule := range rules {
		if _, _, err := sandbox.ParseCacheRule(rule); err != nil {
			msg := err.Error()
			if before, _, ok := strings.Cut(msg, ". Try: "); ok {
				msg = before
			}
			msg = strings.TrimSuffix(msg, ".")
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "cache_path_invalid",
				Message:  fmt.Sprintf("%s: %s", label, msg),
			})
		}
	}
	return out
}

func validateSandboxImagePolicy(abbrev string, ip client.ImagePolicySettings, ins *client.TOMLInspection, expandTilde func(string) string) []ConfigFinding {
	var out []ConfigFinding
	addErr := func(key, msg string) {
		out = append(out, badValueFinding(abbrev, ins.Pos("sandbox", "image_policy", key), msg, nil))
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

func validateMirrorPrivateSetting(abbrev string, pos client.ConfigPos, field, raw string) []ConfigFinding {
	if raw == "" {
		return nil
	}
	if _, err := api.ParseMirrorPrivate(raw); err == nil {
		return nil
	}
	return []ConfigFinding{badValueFinding(abbrev, pos,
		fmt.Sprintf(`%s must be "skip" or "refuse", not %q`, field, raw),
		suggestStrings(raw, []string{api.MirrorPrivateSkip, api.MirrorPrivateRefuse}))}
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
			out = append(out, badValueFinding(abbrev, pos, fmt.Sprintf("%s has invalid SSH key name %q", label, raw), nil))
			continue
		}
		if drop || !checkSecrets {
			continue
		}
		entry, ok := secrets[s]
		if !ok {
			out = append(out, badValueFinding(abbrev, pos, fmt.Sprintf("%s names unknown secret %q", label, s), nil))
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
		out = append(out, badValueFinding(abbrev, ins.HostPos(idx, "prepared", "level"),
			fmt.Sprintf(`host %q prepared.level must be "none", "process", "gvisor" or "microvm", not %q`, label, v),
			suggestStrings(v, []string{"none", "process", "gvisor", "microvm"})))
	}
	if v := h.Prepared.LevelAfterRoot; !validLevel(v) {
		out = append(out, badValueFinding(abbrev, ins.HostPos(idx, "prepared", "level_after_root"),
			fmt.Sprintf(`host %q prepared.level_after_root must be "none", "process", "gvisor" or "microvm", not %q`, label, v),
			suggestStrings(v, []string{"none", "process", "gvisor", "microvm"})))
	}
	if h.Prepared.MemTotal < 0 {
		out = append(out, badValueFinding(abbrev, ins.HostPos(idx, "prepared", "mem_total"),
			fmt.Sprintf("host %q prepared.mem_total must not be negative", label), nil))
	}
	return out
}
