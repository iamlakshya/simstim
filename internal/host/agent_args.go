package host

import (
	"strings"

	"github.com/iamlakshya/simstim/internal/agents"
)

// agentArgsSelectSession reports whether extra agent arguments already choose
// or resume a conversation session according to agent's table data, so the
// agent's default SessionIDFlag placeholder should be omitted to avoid
// conflicting flags.
func agentArgsSelectSession(agent agents.Agent, extra []string) bool {
	if len(agent.SessionSelectFlags) == 0 {
		return false
	}
	for _, arg := range extra {
		if arg == "--" {
			return false
		}
		for _, flag := range agent.SessionSelectFlags {
			if arg == flag {
				return true
			}
			if strings.HasPrefix(flag, "--") && strings.HasPrefix(arg, flag+"=") {
				return true
			}
		}
	}
	return false
}

// stripSessionIDFlag drops agent's SessionIDFlag "{session_uuid}" pair (or
// "<flag>={session_uuid}") from a launch template before variable expansion.
func stripSessionIDFlag(agent agents.Agent, argv []string) []string {
	flag := agent.SessionIDFlag
	if flag == "" {
		return argv
	}
	combined := flag + "={session_uuid}"
	out := make([]string, 0, len(argv))
	for i := 0; i < len(argv); i++ {
		if argv[i] == combined {
			continue
		}
		if argv[i] == flag && i+1 < len(argv) && argv[i+1] == "{session_uuid}" {
			i++
			continue
		}
		out = append(out, argv[i])
	}
	return out
}
