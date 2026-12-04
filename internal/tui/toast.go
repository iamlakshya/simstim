package tui

import (
	"slices"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/client"
)

type toastKind int

const (
	toastInfo toastKind = iota
	toastSuccess
	toastWarning
	toastError
)

// maxToasts is how many toasts show at once. More wait in a bounded queue.
const (
	maxToasts     = 3
	maxToastQueue = 32
)

type toast struct {
	kind       toastKind
	text, hint string
	life       time.Duration
	at, until  time.Time // shown at, gone at
	displayed  bool      // true once rendered within noteRows
}

type toastTickMsg struct{}

// toastStack holds the visible toasts and the bounded queue behind them.
type toastStack struct {
	shown       []toast
	queue       []toast
	renderAware bool
}

func lifeOf(k toastKind) time.Duration {
	if k == toastError {
		return toastErrorLife
	}
	return toastLife
}

// dismiss removes any shown or queued toast matching text (such as an
// in-progress notice superseded by completion or an error).
func (t *toastStack) dismiss(text string) {
	text = client.CleanLine(text)
	t.shown = slices.DeleteFunc(t.shown, func(x toast) bool { return x.text == text })
	t.queue = slices.DeleteFunc(t.queue, func(x toast) bool { return x.text == text })
}

// push adds a toast. A repeat of a visible one extends it instead. A toast
// with a step to try lasts as long as an error, so there is time to read it.
func (t *toastStack) push(now time.Time, kind toastKind, text, hint string) {
	// A toast can hold what a host sent: a name, a path, an error.
	text, hint = client.CleanLine(text), client.CleanLine(hint)
	life := lifeOf(kind)
	if hint != "" {
		life = toastErrorLife
	}
	for i := range t.shown {
		if t.shown[i].text == text {
			t.shown[i].until = now.Add(life)
			return
		}
	}
	for _, q := range t.queue {
		if q.text == text {
			return
		}
	}
	nt := toast{kind: kind, text: text, hint: hint, life: life, at: now, until: now.Add(life)}
	if len(t.shown) < maxToasts {
		t.shown = append(t.shown, nt)
		return
	}
	t.enqueueBounded(nt)
}

// enqueueBounded adds nt to t.queue while keeping len(t.queue) <= maxToastQueue.
// When full, it drops the oldest lowest-severity non-error entry first so
// actionable errors survive notice bursts.
func (t *toastStack) enqueueBounded(nt toast) {
	if len(t.queue) < maxToastQueue {
		t.queue = append(t.queue, nt)
		return
	}
	dropIdx := -1
	for _, dropKind := range []toastKind{toastInfo, toastSuccess, toastWarning} {
		for i, q := range t.queue {
			if q.kind == dropKind {
				dropIdx = i
				break
			}
		}
		if dropIdx >= 0 {
			break
		}
	}
	if dropIdx < 0 {
		if nt.kind != toastError {
			return
		}
		dropIdx = 0
	}
	copy(t.queue[dropIdx:], t.queue[dropIdx+1:])
	t.queue[len(t.queue)-1] = nt
}

// expire drops the toasts whose time is up and shows queued ones. When notices
// have been rendered, a toast that could not fit in noteRows stays queued in
// shown and starts its lifetime once it becomes visible. It reports whether
// anything is left to time.
func (t *toastStack) expire(now time.Time) bool {
	kept := t.shown[:0]
	for _, x := range t.shown {
		if t.renderAware && !x.displayed {
			x.at, x.until = now, now.Add(x.life)
			kept = append(kept, x)
			continue
		}
		if now.Before(x.until) {
			kept = append(kept, x)
		}
	}
	for i := len(kept); i < len(t.shown); i++ {
		t.shown[i] = toast{}
	}
	t.shown = kept
	for len(t.shown) < maxToasts && len(t.queue) > 0 {
		q := t.queue[0]
		copy(t.queue, t.queue[1:])
		t.queue[len(t.queue)-1] = toast{}
		t.queue = t.queue[:len(t.queue)-1]
		q.at, q.until = now, now.Add(q.life)
		q.displayed = false
		t.shown = append(t.shown, q)
	}
	return len(t.shown) > 0
}

// next is the time until the first visible toast expires.
func (t *toastStack) next(now time.Time) (time.Duration, bool) {
	if len(t.shown) == 0 {
		return 0, false
	}
	var first time.Time
	for _, x := range t.shown {
		if t.renderAware && !x.displayed {
			continue
		}
		if first.IsZero() || x.until.Before(first) {
			first = x.until
		}
	}
	if first.IsZero() {
		first = t.shown[0].until
		for _, x := range t.shown[1:] {
			if x.until.Before(first) {
				first = x.until
			}
		}
	}
	return max(first.Sub(now), 10*time.Millisecond), true
}

func (m *Model) toast(kind toastKind, text string) tea.Cmd {
	m.toasts.push(m.now(), kind, text, "")
	return m.after(lifeOf(kind), toastTickMsg{})
}

// toastErr shows an error with its "Try:" line.
func (m *Model) toastErr(err error) tea.Cmd {
	msg, hint := errText(err)
	m.toasts.push(m.now(), toastError, sentence(msg), hint)
	return m.after(toastErrorLife, toastTickMsg{})
}

// toastNext shows a notice with the step to try next under it.
func (m *Model) toastNext(kind toastKind, text, hint string) tea.Cmd {
	m.toasts.push(m.now(), kind, text, hint)
	return m.after(toastErrorLife, toastTickMsg{})
}

// nextLines draws the step to try next: a cyan arrow, then the step.
func nextLines(hint string, w int) []string {
	lines := wrap(hint, w-2)
	out := make([]string, 0, len(lines))
	for i, l := range lines {
		lead := sAccent.Render(glyphNext) + " "
		if i > 0 {
			lead = "  "
		}
		out = append(out, lead+sLink.Render(l))
	}
	return out
}

// noticeLine is one line of a notice, how visible it is as it fades, and
// when it came, for its slide.
type noticeLine struct {
	s     string
	alpha float64
	at    time.Time
}

// noticeLines draws complete toasts that fit in noteRows, newest lowest:
// a glyph and the text, or for an error a red cross and the step to try next
// (docs/contributing/ux-spec.md 2.8). A notice that wraps past noteRows keeps
// its headline and first hint line so the error message is never dropped, and
// notices hidden by space limits keep their expiry paused until displayed.
func (m *Model) noticeLines(w int) []noticeLine {
	if len(m.toasts.shown) == 0 {
		return nil
	}
	m.toasts.renderAware = true
	now := m.now()

	rendered := make([][]string, len(m.toasts.shown))
	for i := range m.toasts.shown {
		rendered[i] = renderToastWithin(m.toasts.shown[i], w, noteRows)
	}

	// Select complete toasts from newest to oldest within the noteRows budget.
	chosen := make([]int, 0, len(m.toasts.shown))
	used := 0
	for i := len(m.toasts.shown) - 1; i >= 0; i-- {
		n := len(rendered[i])
		if n == 0 {
			continue
		}
		if used+n > noteRows {
			continue
		}
		chosen = append(chosen, i)
		used += n
		if used == noteRows {
			break
		}
	}

	var out []noticeLine
	for k := len(chosen) - 1; k >= 0; k-- {
		idx := chosen[k]
		if !m.toasts.shown[idx].displayed {
			m.toasts.shown[idx].displayed = true
			m.toasts.shown[idx].at = now
			m.toasts.shown[idx].until = now.Add(m.toasts.shown[idx].life)
		}
		t := m.toasts.shown[idx]
		a := m.noticeAlpha(t)
		for _, l := range rendered[idx] {
			out = append(out, noticeLine{l, a, t.at})
		}
	}
	return out
}

func renderToastWithin(t toast, w, budget int) []string {
	var msgLines, hintLines []string
	switch t.kind {
	case toastError:
		msgLines = errorBlock(t.text, "", w)
		if t.hint != "" {
			hintLines = nextLines(t.hint, w)
		}
	default:
		glyph, st, text := glyphInfo, sAccent, sFaint
		switch t.kind {
		case toastSuccess:
			glyph, st, text = glyphOK, sSuccess, sPlain
		case toastWarning:
			glyph, st, text = glyphNeedsInput, sWarning, sPlain
		default:
			// Info keeps the defaults above; errors are handled in the outer switch.
		}
		for i, l := range wrap(t.text, w-2) {
			lead := "  "
			if i == 0 {
				lead = st.Render(glyph) + " "
			}
			msgLines = append(msgLines, lead+text.Render(l))
		}
		if t.hint != "" {
			hintLines = nextLines(t.hint, w)
		}
	}
	if len(msgLines)+len(hintLines) <= budget {
		return append(msgLines, hintLines...)
	}
	if budget <= 0 {
		return nil
	}
	if len(hintLines) == 0 || budget == 1 {
		out := msgLines[:min(len(msgLines), budget)]
		if len(out) > 0 && len(msgLines) > budget {
			out[len(out)-1] = trunc(out[len(out)-1], w)
		}
		return out
	}
	// Reserve one row for the first hint line so both error text and recovery hint stay visible.
	msgCap := budget - 1
	var out []string
	if len(msgLines) > 0 {
		keep := min(len(msgLines), msgCap)
		out = append(out, msgLines[:keep]...)
		if len(msgLines) > keep {
			out[keep-1] = appendEllipsis(out[keep-1], w)
		}
	}
	hintLine := hintLines[0]
	if len(hintLines) > 1 {
		hintLine = appendEllipsis(hintLine, w)
	}
	return append(out, hintLine)
}

func appendEllipsis(line string, w int) string {
	if cells(line) >= w {
		return trunc(line, w)
	}
	return line + sFaint.Render("…")
}

// onToastTick drops expired toasts and waits for the next to expire.
func (m *Model) onToastTick() tea.Cmd {
	if m.toasts.expire(m.now()) {
		if d, ok := m.toasts.next(m.now()); ok {
			return m.after(d, toastTickMsg{})
		}
	}
	return nil
}
