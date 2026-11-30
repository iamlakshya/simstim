package client

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/proto"
)

// A host's answers are not trusted: a session can write its own reason, and
// a host can send any text. The client cleans the text that it draws from a
// host with api.CleanText, so that no control, bidirectional, zero-width or
// tag character reaches the user's terminal through the client's own
// screens. Cleaning changes some text, so it makes copies to draw. The
// values that go back to a host (IDs, names, folders, secret names) stay
// as the host sent them, and so does JSON output, which escapes them
// instead. The errors in a host's answers are only drawn, so they are
// cleaned as they arrive (hostError, tailStderr), and so is what a host
// writes to the user's terminal while the client sets it up (cleanWriter).
// A command that the client prints or copies names a session by its ID,
// never by a name that the host chose (CommandTarget).

// The most runes of one string from a host that the client draws.
const (
	textMax = 1024 // a name, a state, a reason or a message
	pathMax = 4096 // a path, as PATH_MAX on Linux
)

// CleanLine cleans one line of text from a host, to draw.
func CleanLine(s string) string { return api.CleanText(s, textMax) }

// CleanPath cleans a path on a host, to draw.
func CleanPath(s string) string { return api.CleanText(s, pathMax) }

// ShowPath is a path from a host as a question shows it before the user
// answers: cleaned, or, when cleaning would change it, quoted with every
// character that is not ASCII escaped, so that the user sees what it holds.
func ShowPath(p string) string {
	if c := CleanPath(p); c != p {
		return strconv.QuoteToASCII(p)
	}
	return p
}

// OSCText keeps text from a host safe inside an OSC string, such as a
// desktop notification: it cleans the text, and turns each ";", which
// ends a field, into a space.
func OSCText(s string) string { return oscText(s, textMax) }

// oscText is OSCText that keeps at most maxRunes runes.
func oscText(s string, maxRunes int) string {
	return strings.ReplaceAll(api.CleanText(s, maxRunes), ";", " ")
}

// CommandTarget is host/session as a command that the client prints,
// suggests or copies names it. It names the session by its ID, never by a
// name that the host chose, and quotes the target for a POSIX shell when it
// holds anything else than letters, digits and . _ / -. So pasting the
// command runs nothing but the command.
func CommandTarget(host, id string) string { return ShellQuote(CleanLine(host + "/" + id)) }

// ShellQuote quotes s as one word for a POSIX shell. A word of letters,
// digits and . _ / - stays as it is.
func ShellQuote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._/-") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// cleanWriter passes what a host writes for the user's terminal on, such
// as ssh's stderr, cleaned (api.CleanText). It keeps each line break, and
// passes a line on as it comes, so that a prompt without a line break shows
// at once. It holds back only a character that a write cut in two, until
// Flush.
type cleanWriter struct {
	w    io.Writer
	tail []byte
}

func (c *cleanWriter) Write(p []byte) (int, error) {
	buf := slices.Concat(c.tail, p)
	c.tail = nil
	if n := cutRune(buf); n > 0 {
		c.tail = append([]byte(nil), buf[len(buf)-n:]...)
		buf = buf[:len(buf)-n]
	}
	var out []byte
	for len(buf) > 0 {
		line, rest, nl := bytes.Cut(buf, []byte("\n"))
		out = append(out, api.CleanText(string(line), len(line))...)
		if nl {
			out = append(out, '\n')
		}
		buf = rest
	}
	if len(out) > 0 {
		if _, err := c.w.Write(out); err != nil {
			return 0, err //nolint:wrapcheck // the terminal's own error, passed on as a writer does
		}
	}
	return len(p), nil
}

// Flush writes what Write held back, cleaned.
func (c *cleanWriter) Flush() {
	if len(c.tail) > 0 {
		_, _ = c.w.Write([]byte(api.CleanText(string(c.tail), len(c.tail))))
		c.tail = nil
	}
}

// cutRune is how many bytes at the end of b start a character that is not
// whole yet.
func cutRune(b []byte) int {
	for n := 1; n < utf8.UTFMax && n <= len(b); n++ {
		if utf8.RuneStart(b[len(b)-n]) {
			if utf8.FullRune(b[len(b)-n:]) {
				return 0
			}
			return n
		}
	}
	return 0
}

// cleanLines cleans each line of a list from a host, in a new list.
func cleanLines(list []string, clean func(string) string) []string {
	if list == nil {
		return nil
	}
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = clean(s)
	}
	return out
}

// CleanSession is a copy of a session row to draw, with every string that
// the host sent cleaned. Requests use the row as the host sent it.
func CleanSession(s Session) Session {
	s.ID, s.Name, s.Agent = CleanLine(s.ID), CleanLine(s.Name), CleanLine(s.Agent)
	s.SandboxOf, s.ForkOf, s.ForkOfName, s.Task = CleanLine(s.SandboxOf), CleanLine(s.ForkOf), CleanLine(s.ForkOfName), CleanLine(s.Task)
	s.Cwd = CleanPath(s.Cwd)
	s.State, s.Source, s.Reason = CleanLine(s.State), CleanLine(s.Source), CleanLine(s.Reason)
	s.Signal, s.Unit, s.HostVersion = CleanLine(s.Signal), CleanLine(s.Unit), CleanLine(s.HostVersion)
	s.Unknown, s.Profile, s.Repo = CleanLine(s.Unknown), CleanLine(s.Profile), CleanLine(s.Repo)
	s.PlacedBy, s.PlaceReason = CleanLine(s.PlacedBy), CleanLine(s.PlaceReason)
	s.DecoyDetail = CleanLine(s.DecoyDetail)
	s.LayersHash = CleanLine(s.LayersHash)
	s.RepoSections = cleanLines(s.RepoSections, CleanLine)
	s.Held = cleanLines(s.Held, CleanLine)
	s.MissingSecrets = cleanLines(s.MissingSecrets, CleanLine)
	s.Secrets = cleanLines(s.Secrets, CleanLine)
	s.BoundSecrets = cleanLines(s.BoundSecrets, CleanLine)
	s.ExposedSecrets = cleanLines(s.ExposedSecrets, CleanLine)
	s.SSHKeys = cleanLines(s.SSHKeys, CleanLine)
	if s.CPUPercent != nil {
		v := *s.CPUPercent
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			s.CPUPercent = nil
		} else {
			s.CPUPercent = &v
		}
	}
	if s.Usage != nil {
		s.Usage = cleanSessionUsage(s.Usage)
	}
	if s.Wall != nil {
		s.Wall = cleanWallInfo(s.Wall)
	}
	return s
}

func cleanWallInfo(w *api.WallInfo) *api.WallInfo {
	cp := *w
	cp.Level = CleanLine(cp.Level)
	cp.NextLevel = CleanLine(cp.NextLevel)
	cp.Driver = CleanLine(cp.Driver)
	cp.Version = CleanLine(cp.Version)
	cp.Runtime = CleanLine(cp.Runtime)
	cp.KernelVersion = CleanLine(cp.KernelVersion)
	cp.Floor = CleanLine(cp.Floor)
	cp.DowngradedFrom = CleanLine(cp.DowngradedFrom)
	cp.Preset = CleanLine(cp.Preset)
	cp.PackageManagers = CleanLine(cp.PackageManagers)
	cp.MinReleaseAge = CleanLine(cp.MinReleaseAge)
	cp.Image = CleanLine(cp.Image)
	cp.ImageDigest = CleanLine(cp.ImageDigest)
	cp.System = CleanLine(cp.System)
	cp.GuestHome = CleanPath(cp.GuestHome)
	cp.WorkspaceGuest = CleanPath(cp.WorkspaceGuest)
	cp.CheckpointsPaused = CleanLine(cp.CheckpointsPaused)
	cp.CheckpointsOff = CleanLine(cp.CheckpointsOff)
	cp.Slot = CleanLine(cp.Slot)
	return &cp
}

func cleanSessionUsage(u *api.SessionUsage) *api.SessionUsage {
	cp := u.Clone()
	cp.Total.Model = CleanLine(cp.Total.Model)
	if len(cp.ByModel) > 0 {
		cleaned := make(map[string]api.TokenUsage, len(cp.ByModel))
		for k, v := range cp.ByModel {
			ck := CleanLine(k)
			v.Model = CleanLine(v.Model)
			cleaned[ck] = v
		}
		cp.ByModel = cleaned
	}
	return cp
}

// CleanSessions is CleanSession for each row of a list, in a new list.
func CleanSessions(list []Session) []Session {
	if list == nil {
		return nil
	}
	out := make([]Session, len(list))
	for i, s := range list {
		out[i] = CleanSession(s)
	}
	return out
}

// ValidSessions drops each row of a host's list whose ID is not a session
// ID (api.ValidSessionID), and notes it in the debug log. Every helper
// makes IDs of that form, so such a row comes from a broken or a hostile
// host, and no request could name it safely.
func ValidSessions(host string, list []Session) []Session {
	var out []Session
	for _, s := range list {
		if !api.ValidSessionID(s.ID) {
			DebugLog().Warn("dropped a session whose ID is not a session ID", "host", host, "id", strconv.QuoteToASCII(s.ID))
			continue
		}
		out = append(out, s)
	}
	if out == nil && list != nil {
		out = []Session{}
	}
	return out
}

// CleanChecks cleans a host's checks, in a new list.
func CleanChecks(list []Check) []Check {
	if list == nil {
		return nil
	}
	out := make([]Check, len(list))
	for i, c := range list {
		out[i] = Check{ID: CleanLine(c.ID), Name: CleanLine(c.Name), OK: c.OK, Detail: CleanLine(c.Detail), Fix: CleanLine(c.Fix)}
	}
	return out
}

// CleanAgentChecks cleans a host's agent checks, in a new list.
func CleanAgentChecks(list []AgentCheck) []AgentCheck {
	if list == nil {
		return nil
	}
	out := make([]AgentCheck, len(list))
	for i, c := range list {
		c.Kind, c.Title, c.Support = CleanLine(c.Kind), CleanLine(c.Title), CleanLine(c.Support)
		c.Path, c.Login, c.LoginHow = CleanPath(c.Path), CleanLine(c.Login), CleanLine(c.LoginHow)
		c.PinnedVersion = CleanLine(c.PinnedVersion)
		out[i] = c
	}
	return out
}

// cleanMap cleans the keys and the values of a map from a host, in a new map.
func cleanMap(m map[string]string, value func(string) string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[CleanLine(k)] = value(v)
	}
	return out
}

// CleanWallProbes cleans wall driver probe results from a host, to draw.
func CleanWallProbes(list []api.WallProbe) []api.WallProbe {
	if list == nil {
		return nil
	}
	out := make([]api.WallProbe, len(list))
	for i, w := range list {
		out[i] = api.WallProbe{
			Driver:  CleanLine(w.Driver),
			Level:   CleanLine(w.Level),
			OK:      w.OK,
			Reason:  CleanLine(w.Reason),
			Fix:     CleanLine(w.Fix),
			Version: CleanLine(w.Version),
			Facts:   cleanMap(w.Facts, CleanLine),
		}
	}
	return out
}

// CleanCapProbe cleans every string in a host's sandbox probe, to draw.
func CleanCapProbe(p api.CapProbe) api.CapProbe {
	p.OS, p.Arch, p.Kernel, p.Distro = CleanLine(p.OS), CleanLine(p.Arch), CleanLine(p.Kernel), CleanLine(p.Distro)
	p.User = CleanLine(p.User)
	p.Delegated = cleanLines(p.Delegated, CleanLine)
	p.KVM.Mode, p.KVM.Group = CleanLine(p.KVM.Mode), CleanLine(p.KVM.Group)
	if p.Nitro != nil {
		cp := *p.Nitro
		if len(cp.Pools) > 0 {
			cleaned := make(map[string]int64, len(cp.Pools))
			for k, v := range cp.Pools {
				cleaned[CleanLine(k)] = v
			}
			cp.Pools = cleaned
		}
		p.Nitro = &cp
	}
	p.CPUVirt, p.Virt = CleanLine(p.CPUVirt), CleanLine(p.Virt)
	p.BwrapPath = CleanPath(p.BwrapPath)
	p.BwrapVersion, p.BwrapAppArmor = CleanLine(p.BwrapVersion), CleanLine(p.BwrapAppArmor)
	p.DiskFS = CleanLine(p.DiskFS)
	p.RootSteps = cleanLines(p.RootSteps, CleanLine)
	p.Runtimes = cleanLines(p.Runtimes, CleanLine)
	p.Walls = CleanWallProbes(p.Walls)
	return p
}

// CleanKernelBugs cleans kernel bug check results from a host, to draw.
func CleanKernelBugs(list []api.KernelBugResult) []api.KernelBugResult {
	if list == nil {
		return nil
	}
	out := make([]api.KernelBugResult, len(list))
	for i, kb := range list {
		out[i] = api.KernelBugResult{
			ID:           CleanLine(kb.ID),
			Name:         CleanLine(kb.Name),
			Status:       CleanLine(kb.Status),
			Severity:     CleanLine(kb.Severity),
			Detail:       CleanLine(kb.Detail),
			Fix:          CleanLine(kb.Fix),
			URL:          CleanLine(kb.URL),
			FixedVersion: CleanLine(kb.FixedVersion),
		}
	}
	return out
}

// CleanHostFacts cleans every untrusted string returned by host.facts before
// caching or drawing it (isolation spec 14.10.2).
func CleanHostFacts(f api.HostFacts) api.HostFacts {
	f.BootID = CleanLine(f.BootID)
	f.OS = CleanLine(f.OS)
	f.Arch = CleanLine(f.Arch)
	f.Level = CleanLine(f.Level)
	f.Draining = CleanLine(f.Draining)
	f.Images = cleanLines(f.Images, CleanLine)
	f.Runtimes = cleanLines(f.Runtimes, CleanLine)
	if f.Health != nil {
		out := make([]api.Health, len(f.Health))
		for i, h := range f.Health {
			out[i] = api.Health{
				ID:       CleanLine(h.ID),
				Severity: CleanLine(h.Severity),
				Text:     CleanLine(h.Text),
				Try:      CleanLine(h.Try),
				Level:    CleanLine(h.Level),
			}
		}
		f.Health = out
	}
	return f
}

// CleanHostInfo cleans every string of a host's doctor report, to draw.
func CleanHostInfo(i HostInfo) HostInfo {
	i.Hostname, i.OS, i.Arch = CleanLine(i.Hostname), CleanLine(i.OS), CleanLine(i.Arch)
	i.Kernel, i.Distro, i.Version, i.User, i.Route = CleanLine(i.Kernel), CleanLine(i.Distro), CleanLine(i.Version), CleanLine(i.User), CleanLine(i.Route)
	i.Agents = cleanMap(i.Agents, CleanPath)
	i.AgentVersions = cleanMap(i.AgentVersions, CleanLine)
	i.Checks = CleanChecks(i.Checks)
	i.AgentChecks = CleanAgentChecks(i.AgentChecks)
	i.Walls = CleanWallProbes(i.Walls)
	i.KernelBugs = CleanKernelBugs(i.KernelBugs)
	if i.Sandbox != nil {
		clean := CleanCapProbe(*i.Sandbox)
		i.Sandbox = &clean
	}
	if i.Drain != nil {
		clean := CleanDrain(*i.Drain)
		i.Drain = &clean
	}
	i.Health = CleanHealth(i.Health)
	return i
}

// CleanDrain cleans a host's drain status strings.
func CleanDrain(d api.DrainResult) api.DrainResult {
	d.Reason = CleanLine(d.Reason)
	return d
}

// CleanHealth cleans every string in a slice of host health items.
func CleanHealth(items []api.Health) []api.Health {
	if len(items) == 0 {
		return nil
	}
	out := make([]api.Health, len(items))
	for i, h := range items {
		out[i] = api.Health{
			ID:       CleanLine(h.ID),
			Severity: CleanLine(h.Severity),
			Text:     CleanLine(h.Text),
			Try:      CleanLine(h.Try),
			Level:    CleanLine(h.Level),
		}
	}
	return out
}

// OfferFolders keeps the folders that a host suggests that cleaning leaves
// as they are, and drops the others. A suggestion goes back to the host as
// a session's folder, so it must be the folder that the user sees: a name
// with a hidden character would draw as another folder.
func OfferFolders(r FoldersResult) FoldersResult {
	keep := func(list []string) []string {
		var out []string
		for _, p := range list {
			if CleanPath(p) == p {
				out = append(out, p)
			}
		}
		return out
	}
	return FoldersResult{Matches: keep(r.Matches), Recent: keep(r.Recent), Repos: keep(r.Repos)}
}

// CleanBlock cleans text of one or more lines from a host, to draw: each
// line with CleanLine, and the line breaks kept.
func CleanBlock(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = CleanLine(l)
	}
	return strings.Join(lines, "\n")
}

// tailStderr is the end of what a host wrote to stderr, as an error shows
// it: its last three lines, each one cleaned.
func tailStderr(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > 3 {
		lines = lines[len(lines)-3:]
	}
	return CleanBlock(strings.Join(lines, "\n"))
}

// checkSessionID refuses a session ID in a host's answer that is not one
// (api.ValidSessionID). The client goes on to attach to the session, and
// the ID would reach requests, commands and the terminal's title.
func checkSessionID(host, id string) error {
	if api.ValidSessionID(id) {
		return nil
	}
	return &UserError{Msg: fmt.Sprintf("%s answered with a session ID that is not one: %+q", host, CleanLine(id)),
		Hint: brand.Name + " host add " + host + " (reinstalls the helper)", Code: "protocol"}
}

// hostError is the error that a host sent in its answer, cleaned to draw.
// Its code and its data stay as the host sent them, for the client to act
// on, and its kind comes from its code (HostKind). A question in its data
// is cleaned where it is drawn (ShowPath).
func hostError(e *proto.Error) *UserError {
	return &UserError{Msg: CleanLine(e.Message), Hint: CleanLine(e.Hint), Code: e.Code, Kind: HostKind(e.Code), Data: e.Data}
}
