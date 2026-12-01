package render

import (
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
)

func formatPullLog(door, ev string, d *api.PolicyLogDetail) PolicyLogFormatted {
	if ev == "pulled" {
		summary := ""
		if d != nil && len(d.Repos) > 0 {
			cleaned := make([]string, len(d.Repos))
			for i, r := range d.Repos {
				cleaned[i] = cleanLogVal(r)
			}
			summary = strings.Join(cleaned, ", ")
		}
		return PolicyLogFormatted{Door: door, Action: "pulled", Summary: summary}
	}
	var parts []string
	if d != nil {
		if d.Mode == "stopped" {
			parts = append(parts, "stopped")
		}
		switch {
		case d.Empty != nil && *d.Empty:
			parts = append(parts, "empty")
		case d.SizeBytes > 0:
			parts = append(parts, formatPolicyLogBytes(d.SizeBytes))
		}
		if d.Head != "" {
			parts = append(parts, "head "+cleanLogVal(d.Head))
		}
		if len(parts) == 0 && d.Message != "" {
			parts = append(parts, cleanLogVal(d.Message))
		}
	}
	return PolicyLogFormatted{Door: door, Action: "pull", Summary: strings.Join(parts, "  ")}
}

func formatPortLog(door, ev string, d *api.PolicyLogDetail) PolicyLogFormatted {
	action, warn := cleanLogVal(strings.TrimPrefix(ev, "port_")), false
	if action == "refused" {
		action, warn = "refuse", true
	}
	var parts []string
	if d != nil {
		if d.Port > 0 {
			parts = append(parts, fmt.Sprintf("port %d", d.Port))
		}
		if d.Reason != "" {
			parts = append(parts, cleanLogVal(d.Reason))
		}
		if len(parts) == 0 && d.Message != "" {
			parts = append(parts, cleanLogVal(d.Message))
		}
	}
	return PolicyLogFormatted{Door: door, Action: action, Summary: strings.Join(parts, "  "), Warn: warn}
}

func formatSSHLog(door, ev string, d *api.PolicyLogDetail) PolicyLogFormatted {
	action := "sign"
	switch ev {
	case "ssh_key_armed":
		action = "armed"
	case "ssh_open":
		action = "open"
	case "ssh_close":
		action = "close"
	}
	var parts []string
	if d != nil {
		if d.Key != "" {
			parts = append(parts, cleanLogVal(d.Key))
		}
		if d.Algorithm != "" {
			parts = append(parts, cleanLogVal(d.Algorithm))
		} else if d.Fingerprint != "" {
			parts = append(parts, cleanLogVal(d.Fingerprint))
		}
		if d.HostKey != "" {
			parts = append(parts, "host "+cleanLogVal(d.HostKey))
		}
		if len(parts) == 0 && d.Message != "" {
			parts = append(parts, cleanLogVal(d.Message))
		}
	}
	return PolicyLogFormatted{Door: door, Action: action, Summary: strings.Join(parts, "  ")}
}

func formatSecretLog(door, ev string, d *api.PolicyLogDetail) PolicyLogFormatted {
	if ev == "decoy" {
		summary := ""
		if d != nil {
			if d.Reason != "" {
				summary = cleanLogVal(d.Reason)
			} else if d.Message != "" {
				summary = cleanLogVal(d.Message)
			}
		}
		return PolicyLogFormatted{Door: door, Action: "decoy", Summary: summary, Warn: true}
	}
	if ev == "secret_exposed" {
		var names []string
		if d != nil {
			for _, s := range d.Secrets {
				names = append(names, cleanLogVal(s))
			}
		}
		return PolicyLogFormatted{Door: door, Action: "exposed", Summary: strings.Join(names, ", "), Warn: true}
	}
	summary := ""
	if d != nil {
		switch {
		case d.Subscription != "":
			summary = cleanLogVal(d.Subscription) + " subscription"
			if d.Route != "" {
				summary += " (" + cleanLogVal(d.Route) + ")"
			}
		case d.Routes == 1:
			summary = "1 gateway route"
		case d.Routes > 1:
			summary = fmt.Sprintf("%d gateway routes", d.Routes)
		case d.Message != "":
			summary = cleanLogVal(d.Message)
		}
	}
	return PolicyLogFormatted{Door: door, Action: "armed", Summary: summary}
}

func formatExecLog(door, ev string, d *api.PolicyLogDetail) PolicyLogFormatted {
	switch ev {
	case "exec", "exec_open":
		cmd := ""
		if d != nil {
			cmd = cleanLogVal(d.Command)
		}
		return PolicyLogFormatted{Door: door, Action: "run", Summary: cmd}
	case "spawn":
		ag := ""
		if d != nil {
			ag = cleanLogVal(d.Agent)
		}
		return PolicyLogFormatted{Door: door, Action: "spawn", Summary: ag}
	default:
		reason := ""
		if d != nil {
			reason = cleanLogVal(d.Reason)
		}
		return PolicyLogFormatted{Door: door, Action: "kill", Summary: reason}
	}
}

func formatSFTPLog(door, ev string, d *api.PolicyLogDetail) PolicyLogFormatted {
	if ev == "upload" {
		file := ""
		if d != nil {
			file = cleanLogVal(d.File)
		}
		return PolicyLogFormatted{Door: door, Action: "upload", Summary: file}
	}
	return PolicyLogFormatted{Door: door, Action: "open"}
}

func formatWallPolicyLog(door, ev string, e api.PolicyLogEntry, d *api.PolicyLogDetail) PolicyLogFormatted {
	action, warn := wallAction(ev)
	var parts []string
	if e.Wall != "" {
		w := cleanLogVal(e.Wall)
		if e.Driver != "" && e.Driver != e.Wall {
			w += " (" + cleanLogVal(e.Driver) + ")"
		}
		parts = append(parts, w)
	}
	parts = appendWallDetailParts(parts, ev, d)
	if e.Signal != "" {
		parts = append(parts, "signal "+cleanLogVal(e.Signal))
	}
	if e.ExitCode != nil {
		parts = append(parts, fmt.Sprintf("exit %d", *e.ExitCode))
	}
	if e.OOM {
		parts = append(parts, "oom")
		warn = true
	}
	if len(parts) == 0 && ev == "link_silent" {
		parts = append(parts, "guest link silent")
	}
	return PolicyLogFormatted{Door: door, Action: action, Summary: strings.Join(parts, "  "), Warn: warn}
}

func wallAction(ev string) (string, bool) {
	switch ev {
	case "start":
		return "start", false
	case "wall_downgraded":
		return "downgraded", true
	case "stop", "host_stop", "pause_memory":
		return "stop", false
	case "idle_stop", "idle_pause_memory":
		return "idle", false
	case "resume_memory":
		return "resume", false
	case "resume_memory_fallback":
		return "fallback", true
	case "max_run":
		return "max_run", false
	case "disk_full", "disk_full_stop":
		return "disk", true
	case "guest_end":
		return "exited", false
	case "link_silent":
		return "silent", true
	case "link_error", "fork_failed":
		return "error", true
	case "frame_refused":
		return "refuse", true
	case "fork", "rename":
		return ev, false
	case "image_save":
		return "image", false
	default:
		a := cleanLogVal(ev)
		return a, strings.Contains(a, "denied") || strings.Contains(a, "refused") || strings.Contains(a, "error") || strings.Contains(a, "failed")
	}
}

func appendWallDetailParts(parts []string, ev string, d *api.PolicyLogDetail) []string {
	if d == nil {
		return parts
	}
	switch {
	case ev == "fork" && len(d.Children) > 0:
		cleaned := make([]string, len(d.Children))
		for i, c := range d.Children {
			cleaned[i] = cleanLogVal(c)
		}
		return append(parts, strings.Join(cleaned, ", "))
	case ev == "rename" && d.Name != "":
		return append(parts, cleanLogVal(d.Name))
	case ev == "frame_refused" && d.Direction != "" && d.FrameType != "":
		return append(parts, cleanLogVal(d.Direction)+" frame "+cleanLogVal(d.FrameType))
	case d.Reason != "":
		return append(parts, cleanLogVal(d.Reason))
	case d.Message != "":
		return append(parts, cleanLogVal(d.Message))
	default:
		return parts
	}
}

func cleanLogVal(s string) string {
	return api.CleanText(strings.TrimSpace(s), policyLogCleanMax)
}

func formatPolicyLogBytes(b int64) string {
	const kib, mib, gib = 1 << 10, 1 << 20, 1 << 30
	switch {
	case b >= gib:
		return strings.TrimSuffix(fmt.Sprintf("%.1f", float64(b)/gib), ".0") + " GiB"
	case b >= mib:
		return fmt.Sprintf("%d MiB", b>>20)
	case b >= kib:
		return fmt.Sprintf("%d KiB", b>>10)
	default:
		return fmt.Sprintf("%d B", b)
	}
}
