package host

import (
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
)

// applyUserAndIdentityEnv merges user-configured env vars into base and always
// forces the session's identity variables (and BROWSER on walled sessions) on
// top so identity vars win over all layers (spec 17.2).
func applyUserAndIdentityEnv(base []string, userEnv map[string]string, id, hostName, agentKind, sandboxName string, walled bool) []string {
	browserPath := ""
	if walled {
		browserPath = filepath.Join(paths.GuestRuntimeDir(id), "browser")
	}
	return applyUserAndIdentityEnvWithBrowser(base, userEnv, id, hostName, agentKind, sandboxName, browserPath)
}

func applyUserAndIdentityEnvWithBrowser(base []string, userEnv map[string]string, id, hostName, agentKind, sandboxName, browserPath string) []string {
	if hostName == "" {
		hostName, _ = os.Hostname()
	}
	overrides := make(map[string]string, len(userEnv)+6)
	for k, v := range userEnv {
		if strings.HasPrefix(k, brand.EnvPrefix()) {
			continue
		}
		overrides[k] = v
	}
	if browserPath != "" {
		overrides["BROWSER"] = browserPath
	}
	overrides[brand.Env("SESSION")] = id
	if hostName != "" {
		overrides[brand.Env("HOST")] = hostName
	}
	if agentKind != "" {
		overrides[brand.Env("AGENT")] = agentKind
	}
	if sandboxName != "" {
		overrides[brand.Env("SANDBOX")] = sandboxName
	}

	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		if _, replaced := overrides[k]; replaced {
			continue
		}
		out = append(out, kv)
	}
	keys := make([]string, 0, len(overrides))
	for k := range overrides {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, k+"="+overrides[k])
	}
	return out
}

// filterSandboxEnv merges sandbox.env defaults and session env overrides for
// WallRecord.SandboxEnv, stripping protected identity variables
// (brand.EnvPrefix) and BROWSER so guest init's ApplyPackageSettings cannot
// overwrite them (spec 17.2).
func filterSandboxEnv(sessionEnv, sandboxEnv map[string]string) map[string]string {
	if len(sessionEnv) == 0 && len(sandboxEnv) == 0 {
		return nil
	}
	out := make(map[string]string, len(sessionEnv)+len(sandboxEnv))
	for k, v := range sandboxEnv {
		if isProtectedSandboxEnv(k) {
			continue
		}
		out[k] = v
	}
	for k, v := range sessionEnv {
		if isProtectedSandboxEnv(k) {
			continue
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func isProtectedSandboxEnv(k string) bool {
	return k == "BROWSER" || strings.HasPrefix(k, brand.EnvPrefix())
}

// walledSearchPath returns only the PATH value used on the trusted side to
// locate the agent binary, never passing the rest of LoginEnv to the session.
func walledSearchPath() string {
	if login, err := LoginEnv(15 * time.Second); err == nil {
		if p := envValue(login, "PATH"); p != "" {
			return p
		}
	}
	return os.Getenv("PATH")
}

// resolveTerminalEnv returns the effective TERM and COLORTERM values for a.
func resolveTerminalEnv(a NewArgs) (term, colorterm string) {
	term = a.Term
	if !HasTerminfo(term) {
		term = "xterm-256color"
	}
	colorterm = a.ColorTerm
	if colorterm == "" {
		colorterm = "truecolor"
	}
	return term, colorterm
}

// baseTerminalEnvMap builds the shared terminal identity variables for walled
// and joined sessions, returning the chosen TERM alongside the map.
func baseTerminalEnvMap(a NewArgs) (map[string]string, string) {
	term, colorterm := resolveTerminalEnv(a)
	vars := map[string]string{
		"TERM":      term,
		"COLORTERM": colorterm,
	}
	if a.TermProgram != "" {
		vars["TERM_PROGRAM"] = a.TermProgram
	}
	if a.TermProgramVersion != "" {
		vars["TERM_PROGRAM_VERSION"] = a.TermProgramVersion
	}
	return vars, term
}

// applyAgentEnv merges optional inline, sandbox and proxy environment defaults
// from agent into vars.
func applyAgentEnv(vars map[string]string, agent agents.Agent, inline, sandboxVars, proxyVars bool) {
	if inline {
		for k, v := range agent.Inline.Env {
			if v != "" {
				vars[k] = v
			}
		}
	}
	if sandboxVars {
		for k, v := range agent.SandboxEnv {
			if v != "" {
				vars[k] = v
			}
		}
	}
	if proxyVars {
		for k, v := range agent.ProxyEnv {
			if v != "" {
				vars[k] = v
			}
		}
	}
}

func sortedEnvMap(vars map[string]string) []string {
	keys := make([]string, 0, len(vars))
	for k := range vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+vars[k])
	}
	return out
}

// walledEnv constructs the agent's environment from the fixed base of spec 4.2,
// never from LoginEnv.
func walledEnv(a NewArgs, id, guestHome, resolvedBin string, agent agents.Agent, inline bool) (env []string, term string) {
	vars, term := baseTerminalEnvMap(a)
	pathDirs := []string{"/usr/local/bin", "/usr/bin", "/bin"}
	if binDir := filepath.Dir(resolvedBin); binDir != "" && binDir != "." && !slices.Contains(pathDirs, binDir) {
		pathDirs = append([]string{binDir}, pathDirs...)
	}
	// Fixed base from spec 4.2: HOME, USER, LOGNAME, LANG, PATH, terminal vars,
	// session ID, and optional agent inline/sandbox vars. Guest init sets HOOK_SOCK.
	vars["HOME"] = guestHome
	vars["USER"] = "agent"
	vars["LOGNAME"] = "agent"
	vars["LANG"] = "C.UTF-8"
	vars["PATH"] = strings.Join(pathDirs, string(os.PathListSeparator))
	vars[brand.Env("SESSION")] = id
	applyAgentEnv(vars, agent, inline, true, false)
	return sortedEnvMap(vars), term
}

// sessionEnv returns the agent's environment: the login environment, the
// terminal's identity, the session's own variables and those of the agent's
// inline mode. It also returns the TERM it chose.
func sessionEnv(a NewArgs, id string, login []string, agent agents.Agent, inline bool) (env []string, term string) {
	var colorterm string
	term, colorterm = resolveTerminalEnv(a)
	extra := map[string]string{
		"TERM": term, "COLORTERM": colorterm,
		"TERM_PROGRAM": a.TermProgram, "TERM_PROGRAM_VERSION": a.TermProgramVersion,
		// Only the hook socket: guest init places hook.sock in GuestRuntimeDir (spec 21.6).
		brand.Env("SESSION"): id, brand.Env("HOOK_SOCK"): paths.GuestHookSocket(id),
	}
	applyAgentEnv(extra, agent, inline, false, false)
	return AgentEnv(login, extra), term
}
