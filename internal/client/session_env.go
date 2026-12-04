package client

import (
	"strings"
)

// TerminalArgs fills the terminal identity of a new session from this terminal.
func TerminalArgs(a NewArgs, cols, rows int) NewArgs {
	s, warn := DefaultStore().LoadSettingsChecked()
	if warn != "" {
		DebugLog().Warn("cannot read config.toml for terminal defaults", "warn", warn)
	}
	return SessionArgs(a, cols, rows, s)
}

// SessionArgs fills the terminal identity and settings-backed defaults of a
// new session from s using the default Store's environment.
func SessionArgs(a NewArgs, cols, rows int, s Settings) NewArgs {
	return SessionArgsFromEnv(a, cols, rows, s, DefaultStore().Getenv)
}

// SessionArgsFromEnv fills the terminal identity and settings-backed defaults
// of a new session using getenv for TERM, COLORTERM, TERM_PROGRAM and
// TERM_PROGRAM_VERSION.
func SessionArgsFromEnv(a NewArgs, cols, rows int, s Settings, getenv func(string) string) NewArgs {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	a.Term = getenv("TERM")
	a.ColorTerm = getenv("COLORTERM")
	a.TermProgram = getenv("TERM_PROGRAM")
	a.TermProgramVersion = getenv("TERM_PROGRAM_VERSION")
	a.Cols, a.Rows = cols, rows
	a.Inline = a.Inline || s.Agents.Inline
	return a
}

// RemotePath turns a path under this machine's home folder into the same path
// under the host's home folder. Shells expand ~ before the client sees it, so
// "--dir ~/src/app" arrives as /Users/me/src/app and must become ~/src/app.
func RemotePath(p string) string {
	return DefaultStore().RemotePath(p)
}

// RemotePath turns a path under s's home folder into the same path under the
// host's home folder.
func (s *Store) RemotePath(p string) string {
	h := s.HomeDir()
	if h == "" || h == "/" {
		return p
	}
	if p == h {
		return "~"
	}
	if rest, ok := strings.CutPrefix(p, h+"/"); ok {
		return "~/" + rest
	}
	return p
}
