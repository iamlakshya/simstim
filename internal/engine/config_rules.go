package engine

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/keymap"
	"github.com/iamlakshya/simstim/internal/keys"
)

func validateSettings(abbrev string, s client.Settings, ins *client.TOMLInspection, oldMap map[string]string, expandTilde func(string) string) []ConfigFinding {
	var out []ConfigFinding
	addBad := func(pos client.ConfigPos, msg string, sugg []string) {
		out = append(out, ConfigFinding{
			Path:        abbrev,
			Line:        pos.Line,
			Column:      pos.Column,
			Severity:    "error",
			Code:        "bad_value",
			Message:     msg,
			Suggestions: sugg,
		})
	}

	if v := s.UI.Motion; v != "" && v != "auto" && v != "on" && v != "off" {
		addBad(ins.Pos("ui", "motion"),
			fmt.Sprintf(`ui.motion must be "auto", "on" or "off", not %q`, v),
			suggestStrings(v, []string{"auto", "on", "off"}))
	}
	if v := s.Attach.Scrollback; v != "" && v != "keep" && v != "clear" {
		addBad(ins.Pos("attach", "scrollback"),
			fmt.Sprintf(`attach.scrollback must be "keep" or "clear", not %q`, v),
			suggestStrings(v, []string{"keep", "clear"}))
	}
	if v := s.Attach.DetachKey; v != "" {
		if _, err := keys.Parse(v); err != nil {
			addBad(ins.Pos("attach", "detach_key"), "attach.detach_key: "+err.Error(), nil)
		}
	}
	if v := s.Attach.ImagePasteKey; v != "" {
		if _, err := keys.Parse(v); err != nil {
			addBad(ins.Pos("attach", "image_paste_key"), "attach.image_paste_key: "+err.Error(), nil)
		}
	}
	if v := s.Sessions.MemoryMax; v != "" {
		if _, err := api.ParseMemoryMax(v); err != nil {
			addBad(ins.Pos("sessions", "memory_max"), "sessions.memory_max: "+err.Error(), nil)
		}
	}
	if v := s.Sessions.Pull; v != "" {
		if _, err := api.ParsePullMode(v); err != nil {
			addBad(ins.Pos("sessions", "pull"),
				fmt.Sprintf(`sessions.pull must be "ask", "auto" or "never", not %q`, v),
				suggestStrings(v, []string{api.PullModeAsk, api.PullModeAuto, api.PullModeNever}))
		}
	}
	if v := s.Sessions.Editor; v != "" {
		if _, err := client.ParseEditor(v); err != nil {
			addBad(ins.Pos("sessions", "editor"),
				fmt.Sprintf(`sessions.editor must be "code", "cursor" or "zed", not %q`, v),
				suggestStrings(v, client.SupportedEditors))
		}
	}
	if v := s.Sessions.ForwardPorts; v != "" {
		if _, err := api.ParseForwardPortsMode(v); err != nil {
			addBad(ins.Pos("sessions", "forward_ports"),
				fmt.Sprintf(`sessions.forward_ports must be "attached" or "off", not %q`, v),
				suggestStrings(v, []string{api.ForwardPortsAttached, api.ForwardPortsOff}))
		}
	}
	out = append(out, validatePackageSettings(abbrev, s, ins)...)
	out = append(out, validateSandboxCaches(abbrev, s.Sandbox.Caches, ins.Pos("sandbox", "caches"), "sandbox.caches")...)
	out = append(out, validateKeymap(abbrev, s.Keymap, ins, oldMap)...)
	out = append(out, validateSecrets(abbrev, s.Secrets, ins)...)
	out = append(out, validateSandboxSettings(abbrev, s, ins, expandTilde)...)
	out = append(out, validatePolicyLayerRules(abbrev, s, ins)...)
	out = append(out, validatePlacementSettings(abbrev, s, ins)...)
	out = append(out, validateHooks(abbrev, s.Hooks, ins)...)
	return out
}

func validateHooks(abbrev string, hooks []client.HookConfig, ins *client.TOMLInspection) []ConfigFinding {
	if len(hooks) == 0 {
		return nil
	}
	var out []ConfigFinding
	validList := strings.Join(client.LaptopHookEvents, ", ")
	for i, h := range hooks {
		label := fmt.Sprintf("hooks[%d]", i)
		if strings.TrimSpace(h.Run) == "" {
			out = append(out, badValueFinding(abbrev, ins.HookPos(i, "run"),
				fmt.Sprintf("%s needs run (a shell command to run on this laptop)", label), nil))
		}
		for _, ev := range h.Events {
			if !client.KnownLaptopHookEvent(ev) {
				out = append(out, badValueFinding(abbrev, ins.HookPos(i, "events"),
					fmt.Sprintf("%s has unknown event %q; use one of: %s", label, ev, validList),
					suggestStrings(ev, client.LaptopHookEvents)))
			}
		}
		if strings.TrimSpace(h.Timeout) != "" {
			if _, err := client.CheckHookTimeout(h.Timeout); err != nil {
				out = append(out, badValueFinding(abbrev, ins.HookPos(i, "timeout"),
					fmt.Sprintf("%s timeout: %s", label, err.Error()), nil))
			}
		}
	}
	return out
}

func validateKeymap(abbrev string, km map[string]any, ins *client.TOMLInspection, oldMap map[string]string) []ConfigFinding {
	if len(km) == 0 {
		return nil
	}
	knownCmds := keymap.Commands()
	knownSet := make(map[string]bool, len(knownCmds))
	for _, c := range knownCmds {
		knownSet[c] = true
	}

	names := make([]string, 0, len(km))
	for k := range km {
		names = append(names, k)
	}
	sort.Strings(names)

	var out []ConfigFinding
	for _, name := range names {
		pos := ins.Pos("keymap", name)
		if replacement, isOld := oldMap[name]; isOld {
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "warning",
				Code:     "old_name",
				Message:  fmt.Sprintf("%q is an old name; use %q", name, replacement),
			})
		} else if !knownSet[name] {
			out = append(out, ConfigFinding{
				Path:        abbrev,
				Line:        pos.Line,
				Column:      pos.Column,
				Severity:    "error",
				Code:        "bad_value",
				Message:     fmt.Sprintf("unknown launcher command %q in [keymap]", name),
				Suggestions: suggestStrings(name, knownCmds),
			})
		}
		out = append(out, validateKeymapValue(abbrev, name, km[name], pos)...)
	}
	return out
}

func validateKeymapValue(abbrev, name string, val any, pos client.ConfigPos) []ConfigFinding {
	var out []ConfigFinding
	checkOne := func(k string) {
		if err := keymap.CheckKey(k); err != nil {
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "bad_value",
				Message:  fmt.Sprintf("[keymap] %q: %s", name, err.Error()),
			})
		}
	}
	switch x := val.(type) {
	case string:
		checkOne(x)
	case bool:
		// false unbinds; true keeps defaults.
	case []any:
		for _, elem := range x {
			s, ok := elem.(string)
			if !ok {
				out = append(out, ConfigFinding{
					Path:     abbrev,
					Line:     pos.Line,
					Column:   pos.Column,
					Severity: "error",
					Code:     "wrong_type",
					Message:  fmt.Sprintf("[keymap] %q list entries must be key strings", name),
				})
				continue
			}
			checkOne(s)
		}
	default:
		out = append(out, ConfigFinding{
			Path:     abbrev,
			Line:     pos.Line,
			Column:   pos.Column,
			Severity: "error",
			Code:     "wrong_type",
			Message:  fmt.Sprintf("[keymap] %q must be a key string, a list of key strings, or a boolean", name),
		})
	}
	return out
}

func validateHosts(abbrev string, hosts []client.Host, secrets map[string]any, ins *client.TOMLInspection) []ConfigFinding {
	out := make([]ConfigFinding, 0, len(hosts))
	seenNames := map[string]bool{}
	for i, h := range hosts {
		out = append(out, validateHostEntry(abbrev, i, h, secrets, seenNames, ins)...)
	}
	return out
}

func validateHostEntry(abbrev string, idx int, h client.Host, secrets map[string]any, seenNames map[string]bool, ins *client.TOMLInspection) []ConfigFinding {
	var out []ConfigFinding
	addPos := func(pos client.ConfigPos, code, msg string) {
		out = append(out, ConfigFinding{
			Path:     abbrev,
			Line:     pos.Line,
			Column:   pos.Column,
			Severity: "error",
			Code:     code,
			Message:  msg,
		})
	}

	namePos := ins.HostPos(idx, "name")
	switch {
	case strings.TrimSpace(h.Name) == "":
		addPos(ins.HostPos(idx), "bad_host", "host entry is missing a name")
	case !client.ValidHostName(h.Name):
		addPos(namePos, "bad_host", fmt.Sprintf("%q cannot name a host", h.Name))
	case seenNames[h.Name]:
		addPos(namePos, "bad_host", fmt.Sprintf("duplicate host name %q", h.Name))
	default:
		seenNames[h.Name] = true
	}

	if h.Machine == nil && strings.TrimSpace(h.SSH) == "" {
		addPos(ins.HostPos(idx, "ssh"), "bad_host", fmt.Sprintf("host %q needs ssh", hostLabel(h, idx)))
	}
	if h.Provider != nil && strings.TrimSpace(h.Provider.Script) == "" {
		addPos(ins.HostPos(idx, "provider", "script"), "bad_value",
			fmt.Sprintf("host %q has [host.provider] without a script", hostLabel(h, idx)))
	}
	if h.Machine != nil {
		out = append(out, validateMachine(abbrev, idx, h, ins)...)
	}
	out = append(out, validateHostSandbox(abbrev, idx, h, secrets, ins)...)
	for _, sec := range h.Secrets {
		if !client.ValidSecretName(sec) {
			addPos(ins.HostPos(idx, "secrets"), "bad_value",
				fmt.Sprintf("host %q lists invalid secret name %q", hostLabel(h, idx), sec))
		}
	}
	if v := h.WallFloor; v != "" && v != "none" && v != "process" && v != "gvisor" && v != "microvm" {
		pos := ins.HostPos(idx, "wall_floor")
		out = append(out, ConfigFinding{
			Path:        abbrev,
			Line:        pos.Line,
			Column:      pos.Column,
			Severity:    "error",
			Code:        "bad_value",
			Message:     fmt.Sprintf(`host %q wall_floor must be "none", "process", "gvisor" or "microvm", not %q`, hostLabel(h, idx), v),
			Suggestions: suggestStrings(v, []string{"none", "process", "gvisor", "microvm"}),
		})
	}
	if h.Sandbox != nil {
		out = append(out, validateSandboxCaches(abbrev, h.Sandbox.Caches, ins.HostPos(idx, "sandbox", "caches"), fmt.Sprintf("host %q sandbox.caches", hostLabel(h, idx)))...)
	}
	out = append(out, validateHostPolicyLayers(abbrev, idx, h, ins)...)
	if h.Prepared != nil {
		out = append(out, validateHostPrepared(abbrev, idx, h, ins)...)
	}
	out = append(out, validateHostPlace(abbrev, idx, h, ins)...)
	return out
}

func validateMachine(abbrev string, idx int, h client.Host, ins *client.TOMLInspection) []ConfigFinding {
	var out []ConfigFinding
	addPos := func(pos client.ConfigPos, msg string) {
		out = append(out, ConfigFinding{
			Path:     abbrev,
			Line:     pos.Line,
			Column:   pos.Column,
			Severity: "error",
			Code:     "bad_value",
			Message:  msg,
		})
	}
	m := h.Machine
	label := hostLabel(h, idx)
	if strings.TrimSpace(m.Provider) == "" {
		addPos(ins.HostPos(idx, "machine", "provider"), fmt.Sprintf("host %q has [host.machine] without a provider", label))
	}
	if strings.TrimSpace(m.ID) == "" {
		addPos(ins.HostPos(idx, "machine", "id"), fmt.Sprintf("host %q has [host.machine] without an id", label))
	}
	if err := client.CheckIdleStop(m.IdleStop); err != nil {
		addPos(ins.HostPos(idx, "machine", "idle_stop"),
			fmt.Sprintf("host %q idle_stop: %s", label, strings.TrimSuffix(err.Error(), ".")))
	}
	if v := m.BusyLease; v != "" {
		if d, err := time.ParseDuration(v); err != nil || d <= 0 {
			addPos(ins.HostPos(idx, "machine", "busy_lease"),
				fmt.Sprintf("host %q busy_lease: %q is not a positive duration", label, v))
		}
	}
	if v := m.Stdin; v != "" && v != "send" && v != "stream" {
		out = append(out, ConfigFinding{
			Path:        abbrev,
			Line:        ins.HostPos(idx, "machine", "stdin").Line,
			Column:      ins.HostPos(idx, "machine", "stdin").Column,
			Severity:    "error",
			Code:        "bad_value",
			Message:     fmt.Sprintf(`host %q stdin must be "send" or "stream", not %q`, label, v),
			Suggestions: suggestStrings(v, []string{"send", "stream"}),
		})
	}
	return out
}

func validateHostsDefault(abbrev, def string, hosts []client.Host, ins *client.TOMLInspection) []ConfigFinding {
	v := strings.TrimSpace(def)
	if v == "" || strings.EqualFold(v, client.HostAuto) {
		return nil
	}
	pos := ins.Pos("default")
	if !client.ValidHostName(v) {
		return []ConfigFinding{badValueFinding(abbrev, pos, fmt.Sprintf("default %q cannot name a host", v), nil)}
	}
	names := make([]string, 0, len(hosts))
	for _, h := range hosts {
		names = append(names, h.Name)
		if h.Name != v {
			continue
		}
		if client.IsSharedHost(h) {
			return []ConfigFinding{badValueFinding(abbrev, pos, fmt.Sprintf("default host %q is a shared host, so it cannot be the default", h.Name), nil)}
		}
		return nil
	}
	return []ConfigFinding{badValueFinding(abbrev, pos, fmt.Sprintf("default host %q is not a saved host", v), suggestStrings(v, names))}
}

func hostLabel(h client.Host, idx int) string {
	if strings.TrimSpace(h.Name) != "" {
		return h.Name
	}
	return fmt.Sprintf("#%d", idx+1)
}
