package host

import "strings"

// agentArgsSelectSession reports whether extra agent arguments already choose
// or resume a conversation session, so the agent's default --session-id
// placeholder should be omitted to avoid conflicting flags.
func agentArgsSelectSession(extra []string) bool {
	for _, arg := range extra {
		if arg == "--" {
			return false
		}
		switch arg {
		case "--resume", "-r", "--continue", "-c", "--session-id":
			return true
		}
		if strings.HasPrefix(arg, "--resume=") || strings.HasPrefix(arg, "--session-id=") {
			return true
		}
	}
	return false
}

// stripSessionIDFlag drops a "--session-id {session_uuid}" pair from a launch
// template before variable expansion.
func stripSessionIDFlag(argv []string) []string {
	out := make([]string, 0, len(argv))
	for i := 0; i < len(argv); i++ {
		if argv[i] == "--session-id" && i+1 < len(argv) && argv[i+1] == "{session_uuid}" {
			i++
			continue
		}
		out = append(out, argv[i])
	}
	return out
}
