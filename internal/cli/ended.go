package cli

import (
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/proto"
)

// Sessions whose agent has ended, as ls and attach show them. The rule that
// tells them apart is in internal/client/ended.go, which the launcher uses
// too.

// endMessage is what attach prints when the agent of the session id ended,
// with the step to try next when there is one. The step names the session
// by host/ID, so id is the ID as the host sent it.
func endMessage(name, host, id string, e *proto.Ended) string {
	rawHost := host
	name, host = shownShort(name), shownShort(host)
	if e.ExitCode == -1 {
		return fmt.Sprintf("\r\nThe session %s on %s stopped.\n", name, host)
	}
	why := fmt.Sprintf("exit code %d", e.ExitCode)
	if e.OOM {
		why = "out of memory"
	} else if e.Signal != "" {
		why = shown(e.Signal)
	}
	s := fmt.Sprintf("\r\nThe session %s on %s ended (%s).\n", name, host, why)
	if addr, ok := idAddress(rawHost, id); ok {
		if hint := client.EndHint(e, addr); hint != "" {
			s += "\nTry: " + printedOr(rawHost, hint) + "\n"
		}
	}
	return s
}

// stateLabel is a session's state as ls prints it, with why its agent
// ended: "errored (out of memory)", "errored (killed)". On microvm sessions
// with sandbox.sudo or --docker enabled, the row also shows "root" / "docker"
// (isolation spec 7.5, 17.10).
func stateLabel(s client.Session) string {
	st := strings.ReplaceAll(shown(s.State), "_", " ")
	if why := endCause(s); why != "" {
		st += " (" + why + ")"
	}
	if tags := sessionRowTags(s); tags != "" {
		st += " [" + tags + "]"
	}
	return st
}

func sessionRowTags(s client.Session) string {
	var tags []string
	if s.Wall != nil {
		if s.Wall.DowngradedFrom != "" {
			tags = append(tags, "!")
		}
		if s.Wall.Sudo {
			tags = append(tags, "root")
		}
		if s.Wall.Docker {
			tags = append(tags, "docker")
		}
	}
	if s.SSHConnections > 0 {
		tags = append(tags, "ssh")
	}
	return strings.Join(tags, ", ")
}

// endCause is why a session's agent ended, or "" while it runs or when it
// exited with code 0. The host marks every non-zero exit "errored", so the
// cause comes from the out-of-memory mark, the signal and the exit code.
// When the cap stopped another process in the session, the cause says so
// too: "exit code 1, a process hit the cap".
func endCause(s client.Session) string {
	if !client.Ended(s) {
		return ""
	}
	var why string
	switch {
	case s.State == api.StateStopped:
		if s.Wall != nil && s.Wall.MemoryKept {
			why = "memory kept"
		} else {
			why = ""
		}
	case s.State == api.StateLost:
		why = shown(s.Reason)
	case client.CapStopped(s):
		why = "out of memory"
	case s.Signal != "":
		why = shown(s.Signal)
	case s.ExitCode != nil && *s.ExitCode != 0:
		why = fmt.Sprintf("exit code %d", *s.ExitCode)
	}
	if client.ChildStopped(s) {
		why = strings.TrimPrefix(why+", a process hit the cap", ", ")
	}
	return why
}

// endedError is the error for an attach to a session whose agent has
// ended. It reads like the message at the end of an attach (endMessage),
// with the same step after the memory cap (client.EndHint). Otherwise the
// step is a resume, as in the launcher. After a clean exit it also offers
// a delete, and for a lost agent the restore of every lost session.
func endedError(h client.Host, row client.Session) error {
	s := client.CleanSession(row) // only drawn: the message and its step
	why := endCause(s)
	if why == "" && s.ExitCode != nil {
		why = fmt.Sprintf("exit code %d", *s.ExitCode)
	}
	msg := fmt.Sprintf("the session %s on %s ended", shownShort(nameOf(s)), shownShort(h.Name))
	if s.State == api.StateStopped {
		msg = fmt.Sprintf("the session %s on %s is stopped", shownShort(nameOf(s)), shownShort(h.Name))
	} else if why != "" {
		msg += " (" + why + ")"
	}
	ref, ok := idAddress(h.Name, row.ID)
	resume := brand.Name + " resume " + ref
	hint := client.SessionEndHint(s, ref)
	switch {
	case hint != "":
	case s.State == api.StateStopped:
		hint = fmt.Sprintf("%s, or %s rm %s (removes it)", resume, brand.Name, ref)
	case s.State == api.StateLost:
		hint = fmt.Sprintf("%s, or %s host restore %s --all (brings back every lost session)", resume, brand.Name, h.Name)
	case client.CleanExit(s):
		hint = fmt.Sprintf("%s, or %s rm %s (removes it)", resume, brand.Name, ref)
	default:
		hint = resume
	}
	if !ok {
		hint = lsOf(h.Name)
	}
	return &client.UserError{Msg: msg, Hint: printedOr(h.Name, hint), Code: "session_ended"}
}

func lsSessionExtra(s client.Session) string {
	return lsSessionExtraColored(s, false)
}

func lsSessionExtraColored(s client.Session, colour bool) string {
	var extras []string
	if s.ForkOf != "" {
		parent := s.ForkOfName
		if parent == "" {
			parent = s.ForkOf
		}
		extras = append(extras, "forked from "+shown(parent))
	}
	if s.CopiesPending {
		extras = append(extras, "copies not sent")
	}
	if s.Wall != nil && s.Wall.CheckpointsPaused != "" {
		extras = append(extras, "checkpoints paused: "+shown(s.Wall.CheckpointsPaused))
	} else if s.Wall != nil && s.Wall.Level == api.LevelMicroVM && s.Wall.CheckpointsOff != "" {
		extras = append(extras, "checkpoints: off, "+shown(s.Wall.CheckpointsOff))
	}
	extra := ""
	if len(extras) > 0 {
		extra = "  (" + strings.Join(extras, ", ") + ")"
	}
	if s.DecoyUsed {
		if colour {
			extra += "  \x1b[31mdecoy used\x1b[0m"
		} else {
			extra += "  decoy used"
		}
	}
	if advs := client.SessionAdvisories(s); len(advs) > 0 {
		extra += "  exposed (" + client.AdvisoryIDs(advs) + ")"
	}
	if client.SessionRuntimeOutdated(s) {
		extra += "  outdated"
	}
	return extra
}

func lsWallLabel(w *api.WallInfo, drifted bool) string {
	if !api.IsWalled(w) {
		return ""
	}
	lvl := shown(w.Level)
	if lvl == "" {
		return ""
	}
	if w.DowngradedFrom != "" {
		lvl = "! " + lvl
	}
	if drifted {
		lvl += " ~"
	}
	return lvl
}
