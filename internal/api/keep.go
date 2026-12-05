package api

import (
	"fmt"
	"path"
	"strings"
)

// KeepRefusedCode is the error code for a refused [sandbox] keep path.
const KeepRefusedCode = "keep_refused"

// refusedShellStartupPaths lists shell startup and logout files that must not
// be mirrored or persisted across sandbox starts (spec 6.11, 7.1). Agent-owned
// hook config files are declared in internal/agents and enforced alongside this
// table by internal/sandbox.
var refusedShellStartupPaths = map[string]bool{
	".bashrc":                  true,
	".bash_profile":            true,
	".bash_login":              true,
	".bash_logout":             true,
	".profile":                 true,
	".zshrc":                   true,
	".zprofile":                true,
	".zshenv":                  true,
	".zlogin":                  true,
	".zlogout":                 true,
	".kshrc":                   true,
	".cshrc":                   true,
	".tcshrc":                  true,
	".login":                   true,
	".config/fish/config.fish": true,
}

// CheckKeepPath validates one [sandbox] keep entry against POSIX relative path
// rules and shell startup files, returning its normalized relative path under
// /home/agent. Callers validating user-facing sandbox configuration should use
// sandbox.CheckKeepPath to also enforce agent-specific hook files from
// internal/agents.
func CheckKeepPath(raw string) (string, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return "", fmt.Errorf("sandbox.keep entry %q must be a relative file path under the home folder", raw)
	}
	if strings.ContainsAny(raw, "\x00\r\n\\") {
		return "", fmt.Errorf("sandbox.keep entry %q contains a disallowed character", raw)
	}
	if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "~") || strings.HasSuffix(raw, "/") {
		return "", fmt.Errorf("sandbox.keep refuses %q: must be a relative file path under the home folder", raw)
	}
	clean := path.Clean(raw)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("sandbox.keep refuses %q: path escapes the home folder", raw)
	}
	if IsRefusedStartupPath(clean) {
		return "", fmt.Errorf("sandbox.keep refuses %q because shells run it on start", clean)
	}
	return clean, nil
}

// IsRefusedStartupPath reports whether clean (a cleaned POSIX relative path
// under the guest home) names a shell startup or logout file that must not
// persist across sandbox starts or be mirrored from the laptop.
func IsRefusedStartupPath(clean string) bool {
	if refusedShellStartupPaths[clean] {
		return true
	}
	return clean == ".config/fish/conf.d" || strings.HasPrefix(clean, ".config/fish/conf.d/")
}

// OverlapsRefusedStartupPath reports whether clean is a refused shell startup
// path, lies inside a refused startup directory (such as .config/fish/conf.d),
// or is an ancestor directory containing a refused startup path (such as
// .config). When true, it returns the matching startup path.
func OverlapsRefusedStartupPath(clean string) (string, bool) {
	if clean == "" || clean == "." {
		return "", false
	}
	if refusedShellStartupPaths[clean] {
		return clean, true
	}
	const fishConfD = ".config/fish/conf.d"
	if clean == fishConfD || strings.HasPrefix(clean, fishConfD+"/") || strings.HasPrefix(fishConfD, clean+"/") {
		return fishConfD, true
	}
	prefix := clean + "/"
	for p := range refusedShellStartupPaths {
		if strings.HasPrefix(p, prefix) || strings.HasPrefix(clean, p+"/") {
			return p, true
		}
	}
	return "", false
}
