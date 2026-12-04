package tui

import (
	"context"
	"fmt"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/render"
)

type savedImagesMsg struct {
	index client.SavedImageIndex
	err   error
}

// loadSavedImages reads images.lock off the UI thread so View() never does
// synchronous disk I/O on animation or redraw frames.
func (m *Model) loadSavedImages() tea.Cmd {
	be, eng := m.be, m.eng
	return m.bgCmd(func(context.Context) tea.Msg {
		if loader, ok := be.(savedImageLoader); ok {
			idx, err := loader.LoadSavedImages()
			return savedImagesMsg{index: idx, err: err}
		}
		store := client.DefaultStore()
		if eng != nil {
			store = eng.Store()
		}
		idx, err := store.LoadSavedImageIndexStrict()
		return savedImagesMsg{index: idx, err: err}
	})
}

// The line under the sessions (docs/contributing/ux-spec.md 2.4) is about
// the selected session. At the left: why an ended session ended and what to
// do next, or what a running one waits for or is doing now. At the right:
// where it runs, its memory while the agent runs, a note when the memory
// cap stopped another process, and its ID.

// capNote is the note at the right when the memory cap stopped a process
// in the session other than the agent (client.ChildStopped).
const capNote = "a process hit the cap"

// minFacts is how many cells of the facts at the right the keys among the
// next steps leave.
const minFacts = 12

// sessionDetail is the line under the sessions, cw cells wide.
func (m *Model) sessionDetail(h *hostConn, s client.Session, cw int, withHost bool) string {
	s = shown(s)
	now, steps := m.sessionNow(h, s)
	where := homePath(h, s.Cwd)
	if withHost {
		where = h.name() + ":" + where
	}
	mem, cpu := "", ""
	if !ended(s) {
		// After the agent ends, what the session's unit holds is not the
		// agent's: the holder, any process the agent left, and page cache.
		mem = fmtMemory(s.MemoryCurrent, s.MemoryMax)
		if c := render.FormatCPUPercent(s.CPUPercent); c != "" {
			cpu = "CPU " + c
		}
	}
	wallLvl := ""
	if api.IsWalled(s.Wall) {
		wallLvl = s.Wall.Level
	}
	note := sessionDetailNotes(s)
	empty := func(p string) bool { return p == "" }
	head := slices.DeleteFunc([]string{where, wallLvl, mem, cpu}, empty)
	tail := m.sessionDetailTail(h, s)
	if now == "" {
		return factsLine(head, note, tail, cw)
	}
	rightW := cw / 2
	if len(steps) > 0 && m.prompt == nil && m.rename == nil {
		// The next steps include keys, so they show only while keys reach
		// the list. They come before the facts.
		keep := min(cells(strings.Join(slices.Concat(head, tail), dot)), minFacts)
		// A key also shows in the keys at the bottom, and the note does not.
		// So when the folder and the note fit beside the reason, the keys
		// leave them room. Otherwise the keys show, and the note does not.
		if noteW := cells(strings.Join(slices.Concat(head, []string{note}), dot)); note != "" && cells(now)+3+noteW <= cw {
			keep = max(keep, noteW)
		}
		if left, ok := withSteps(now, steps, cw-3, keep); ok {
			now, rightW = left, cw-3-cells(left)
		}
	}
	if note != "" {
		// The note shows only when the left still fits whole: it never cuts
		// a question, an activity or a step. Without room, it goes before the
		// folder is cut.
		if w := cw - 3 - cells(now); cells(strings.Join(slices.Concat(head, []string{note}), dot)) <= w {
			rightW = w
		} else {
			note = ""
		}
	}
	right := factsLine(head, note, tail, rightW)
	room := cw - cells(right) - 3
	now = trunc(now, room)
	return now + strings.Repeat(" ", max(room-cells(now), 0)+3) + right
}

func (m *Model) sessionDetailTail(h *hostConn, s client.Session) []string {
	var tail []string
	if s.Lockdown {
		tail = append(tail, "lockdown")
	}
	if m.sessionPolicyDrifted(h, s) {
		tail = append(tail, "policy changed: apply")
	}
	if s.ForkOf != "" {
		parent := s.ForkOfName
		if parent == "" {
			parent = s.ForkOf
		}
		tail = append(tail, "forked from "+parent)
	}
	if api.IsWalled(s.Wall) && s.Wall.Image != "" {
		if origin := m.savedImages.Origin(s.Wall.Image, s.Wall.ImageDigest); origin != "" {
			tail = append(tail, "image "+s.Wall.Image+" (made on "+origin+")")
		}
	}
	if api.IsWalled(s.Wall) && s.Unknown != "" && s.Unknown != "ask" {
		tail = append(tail, "net: "+s.Unknown)
	}
	if s.Claimed {
		tail = append(tail, "(claimed)")
	}
	if s.ID != "" {
		tail = append(tail, s.ID)
	}
	if !h.loaded {
		tail = append(tail, "last seen before this run")
	}
	return tail
}

// sessionDetailNotes collects warning notes for the selected session.
func sessionDetailNotes(s client.Session) string {
	var notes []string
	if s.DecoyUsed {
		if s.DecoyDetail != "" {
			notes = append(notes, "decoy used: "+s.DecoyDetail)
		} else {
			notes = append(notes, "decoy used")
		}
	}
	if client.ChildStopped(s) {
		// The cap stopped another process in the session, not the agent.
		notes = append(notes, capNote)
	}
	if s.Wall != nil && s.Wall.DowngradedFrom != "" {
		lvl := s.Wall.Level
		if lvl == "" {
			lvl = api.LevelNone
		}
		if s.Wall.DowngradedFrom == "default" || s.Wall.DowngradedFrom == api.LevelNone {
			notes = append(notes, "! "+lvl+", downgraded")
		} else {
			notes = append(notes, "! "+lvl+", below the floor "+s.Wall.DowngradedFrom)
		}
	}
	if len(s.ExposedSecrets) > 0 {
		notes = append(notes, "exposed: "+strings.Join(s.ExposedSecrets, ", "))
	}
	if advs := client.SessionAdvisories(s); len(advs) > 0 {
		notes = append(notes, "exposed ("+client.AdvisoryIDs(advs)+")")
	}
	if client.SessionRuntimeOutdated(s) {
		notes = append(notes, "outdated")
	}
	return strings.Join(notes, dot)
}

// sessionNow is the left of the line under the sessions, and the next steps
// that go with it.
func (m *Model) sessionNow(h *hostConn, s client.Session) (string, []hint) {
	if ended(s) {
		glyph, label := m.look(s)
		return glyph.st.Render(glyph.s) + " " + label.st.Render(endWhy(s)), m.endedSteps(h, s)
	}
	switch a := m.activity[sessKey{h.name(), s.ID}]; {
	case s.DecoyUsed:
		msg := "decoy used"
		if s.DecoyDetail != "" {
			msg = "decoy used: " + s.DecoyDetail
		}
		return sDanger.Render(glyphFail + " " + msg), nil
	case s.State == api.StateNeedsInput && (s.Source == api.NetworkSource || len(s.Held) > 0):
		reason := s.Reason
		if reason == "" && len(s.Held) > 0 {
			reason = "wants " + s.Held[0]
		}
		if reason != "" {
			var steps []hint
			if k := m.cmdKey("session: policy"); k != "" {
				steps = []hint{{k, "policy"}}
			}
			return sWarning.Render("● " + reason), steps
		}
	case s.State == api.StateNeedsInput && s.Reason != "":
		return sWarning.Render("● " + s.Reason), nil
	case s.State == api.StateErrored && s.Reason != "":
		return sDanger.Render(glyphFail + " " + s.Reason), nil
	case len(s.MissingSecrets) > 0:
		// After a host restart the agent runs without the secrets it had.
		return sWarning.Render("● started without its secrets: " + strings.Join(s.MissingSecrets, ", ")), nil
	case a.text != "":
		return sAccent.Render("▸ ") + m.decode(a.text, a.at), nil
	}
	return "", nil
}

// withSteps adds to the reason the next steps that fit whole in w cells, in
// order. A key leaves keep cells for the facts at the right. A command may
// take their room too: the line is the one place that shows it with the
// reason. A step that does not fit is left out, and a later one may still
// fit. It reports whether any step fits.
func withSteps(reason string, steps []hint, w, keep int) (string, bool) {
	out, ok := reason, false
	for _, st := range steps {
		room := w - keep
		if st.key == glyphNext {
			room = w
		}
		if next := out + sep + stepText(st); cells(next) <= room {
			out, ok = next, true
		}
	}
	return out, ok
}

// factsLine is the right of the line under the sessions, at most w cells:
// the head and the tail, faint, with the note in yellow between them. The
// note shows whole or not at all.
func factsLine(head []string, note string, tail []string, w int) string {
	lead := strings.Join(head, dot)
	if lead != "" {
		lead += dot
	}
	if note == "" || cells(lead+note) > w {
		return sFaint.Render(trunc(strings.Join(slices.Concat(head, tail), dot), w))
	}
	var b strings.Builder
	b.WriteString(sFaint.Render(lead) + sWarning.Render(note))
	n := cells(lead + note)
	for _, t := range tail {
		if n+cells(dot+t) > w {
			break
		}
		b.WriteString(sFaint.Render(dot + t))
		n += cells(dot + t)
	}
	return b.String()
}

// keyHint is the faint hint of an empty list: "n new session".
func keyHint(key, desc string) string {
	return sKey.Render(key) + sFaint.Render(" "+desc)
}

// hostError says why a host cannot be used, and what to try.
func (m *Model) hostError(h *hostConn, cw int) []string {
	msg, hint := errText(h.err)
	if msg == "" {
		msg = h.name() + " is offline"
	}
	if hint == "" {
		hint = fmt.Sprintf("%s host test %s", brand.Name, client.ShellQuote(h.name()))
	}
	return append(errorBlock(msg, hint, cw), "", sFaint.Render("Retrying in the background."))
}

// errorBlock is an error and the step to try next, wrapped to w cells: a red
// cross and the message, then an arrow and the step.
func errorBlock(msg, hint string, w int) []string {
	var out []string
	for i, l := range wrap(sentence(msg), w-2) {
		lead := sErrHead.Render(glyphFail) + " "
		if i > 0 {
			lead = "  "
		}
		out = append(out, lead+l)
	}
	if hint != "" {
		out = append(out, nextLines(hint, w)...)
	}
	return out
}
