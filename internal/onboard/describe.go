package onboard

import (
	"fmt"
	"path"
	"strings"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

// Line is one agent as a summary shows it: a mark, its title, what is true,
// and what to try next.
type Line struct {
	Kind string
	// Mark is ✓ ready, ! not logged in, ? login unknown, or ✕ not ready.
	Mark  string
	Title string
	// State says what is true, with the path and how the host knows; Short
	// says it in a few words.
	State string
	Short string
	Try   string
}

// HostAgentsReport is the single decision about how a host's agents are
// reported across host add, host doctor, setup and the launcher (decision 0064).
// When Walled is true (floor is process, gvisor or microvm), walled sessions
// run pinned releases from internal/agents/releases.toml and ignore host
// installs.
type HostAgentsReport struct {
	Walled bool
	Floor  string
	Lines  []Line
}

// FirstAgent returns the kind of the first ready agent in a walled report, or
// "" when there is none.
func (r HostAgentsReport) FirstAgent() string {
	for _, l := range r.Lines {
		if l.Mark == "✓" && l.Kind != "" {
			return l.Kind
		}
	}
	return ""
}

// FirstSession returns the suggested command to start the first session on host.
func (r HostAgentsReport) FirstSession(host string) string {
	if a := r.FirstAgent(); a != "" {
		return fmt.Sprintf("%s run --host %s %s", brand.Name, client.ShellWord(host), a)
	}
	return fmt.Sprintf("%s new %s", brand.Name, client.ShellWord(host))
}

// IsWalledFloor reports whether floor names a sandbox wall above none
// (process, gvisor or microvm).
func IsWalledFloor(floor string) bool {
	switch strings.ToLower(strings.TrimSpace(floor)) {
	case api.LevelProcess, api.LevelGVisor, api.LevelMicroVM:
		return true
	default:
		return false
	}
}

// HostAgents decides how to report a host's agents from its sandbox floor,
// architecture and host agent checks.
//
// For walled floors (process, gvisor, microvm), every agent with a pinned
// release in internal/agents/releases.toml for linux/<arch> is reported as
// ready (✓) with its pinned version and whether it is cached on the host or
// fetched on first use. Host-install checks and `agents install` Try hints are
// kept only for unwalled use (floor none or unset).
func HostAgents(host, floor, arch string, checks []api.AgentCheck) HostAgentsReport {
	normFloor := strings.ToLower(strings.TrimSpace(floor))
	if IsWalledFloor(normFloor) {
		return HostAgentsReport{
			Walled: true,
			Floor:  normFloor,
			Lines:  pinnedAgentLines(arch, checks),
		}
	}
	lines := make([]Line, 0, len(checks))
	for _, c := range checks {
		// Skip best-effort agents that the host included solely because a
		// walled pinned artefact is cached on disk.
		if !c.Installed && c.PinnedCached {
			if a, ok := agents.Find(c.Kind); ok && !a.Checked() {
				continue
			}
		}
		lines = append(lines, Describe(host, c))
	}
	return HostAgentsReport{
		Walled: false,
		Floor:  normFloor,
		Lines:  lines,
	}
}

func pinnedAgentLines(arch string, checks []api.AgentCheck) []Line {
	byKind := make(map[string]api.AgentCheck, len(checks))
	for _, c := range checks {
		byKind[c.Kind] = c
	}
	var lines []Line
	for _, a := range agents.Table {
		if a.Release == nil {
			continue
		}
		if arch != "" {
			if _, ok := a.Release.AssetFor("linux", arch); !ok {
				continue
			}
		}
		ver := a.Release.Version
		cached := false
		if c, ok := byKind[a.Kind]; ok {
			if cv := api.CleanText(c.PinnedVersion, 200); cv != "" {
				ver = cv
			}
			cached = c.PinnedCached
		}
		status := "fetched on first use"
		if cached {
			status = "cached"
		}
		state := fmt.Sprintf("%s, %s", ver, status)
		lines = append(lines, Line{
			Kind:  a.Kind,
			Mark:  "✓",
			Title: a.Title,
			State: state,
			Short: state,
		})
	}
	return lines
}

// Describe says where an agent stands on host, from the host's check, and
// what to do next. The check is the host's text, so the line holds it
// cleaned (api.CleanText): the launcher and the command line draw it.
func Describe(host string, c api.AgentCheck) Line {
	c.Kind, c.Title = api.CleanText(c.Kind, 200), api.CleanText(c.Title, 200)
	c.Path, c.LoginHow = api.CleanText(c.Path, 4000), api.CleanText(c.LoginHow, 4000)
	a, _ := agents.Find(c.Kind)
	l := Line{Kind: c.Kind, Mark: "✓", Title: c.Title}
	switch {
	case !c.Installed:
		l.Mark, l.State, l.Short = "✕", "not installed", "not installed"
		l.Try = InstallCommand(host, c.Kind)
	case !c.OnPath:
		l.Mark, l.State, l.Short = "✕", c.Path+" is not on PATH in a login shell", "installed, not on PATH"
		l.Try = PathHint(path.Dir(c.Path))
	case c.Login == api.LoginYes:
		l.State, l.Short = fmt.Sprintf("%s, logged in (%s)", c.Path, c.LoginHow), "installed, logged in"
	case c.Login == api.LoginNo:
		l.Mark, l.State, l.Short = "!", fmt.Sprintf("%s, not logged in (%s)", c.Path, c.LoginHow), "installed, not logged in"
		l.Try = LoginCommand(host, a)
	default:
		l.Mark, l.State, l.Short = "?", fmt.Sprintf("%s, login unknown (%s)", c.Path, c.LoginHow), "installed, login unknown"
		if cmd := LoginCommand(host, a); cmd != "" {
			l.Try = "if it asks you to log in: " + cmd
		}
	}
	if l.Try == "" && c.Login != api.LoginYes && a.Setup != nil && len(a.Setup.LoginEnv) > 0 && c.OnPath {
		l.Try = fmt.Sprintf("pass its key from your laptop: %s new %s --agent %s --secret %s", brand.Name, host, c.Kind, a.Setup.LoginEnv[0])
	}
	return l
}

// PathHint is the command that adds dir, a folder that the host named, to
// PATH in ~/.profile on the host. dir is quoted in the profile line, and the
// line is quoted for the shell that runs the command, so that a quote, $( )
// or a backtick in dir stays text in both.
func PathHint(dir string) string {
	if dir != "" && strings.Trim(dir, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./") == "" {
		return fmt.Sprintf("on the host, add it to PATH: echo 'export PATH=\"%s:$PATH\"' >> ~/.profile", dir)
	}
	line := "export PATH=" + client.ShellWord(dir) + `:"$PATH"`
	return "on the host, add it to PATH: printf '%s\\n' " + client.ShellWord(line) + " >> ~/.profile"
}
