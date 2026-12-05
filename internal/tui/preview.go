package tui

import (
	"context"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	uv "github.com/charmbracelet/ultraviolet"
	"github.com/charmbracelet/x/ansi"

	"github.com/iamlakshya/simstim/internal/render"
	plainscreen "github.com/iamlakshya/simstim/internal/screen"
)

const peekBytes = plainscreen.PeekBytes

// previewState is the preview of the selected session.
type previewState struct {
	key      sessKey
	seq      int
	conn     Conn
	cancel   context.CancelFunc
	loading  bool
	inflight bool
	shot     *screenShot
	err      error
}

type peekMsg struct {
	key  sessKey
	seq  int
	conn Conn
	shot *screenShot
	err  error
}

// previewModal shows the selected session's last screen over the list
// (docs/contributing/ux-spec.md 2.6). It opens on Space and is never a permanent pane.
type previewModal struct{}

func (m *Model) previewOpen() bool {
	_, ok := m.modal.(*previewModal)
	return ok
}

// cancelPreview cancels any in-flight peek request and advances the sequence
// token so stale replies are ignored.
func (m *Model) cancelPreview() {
	if m.preview.cancel != nil {
		m.preview.cancel()
		m.preview.cancel = nil
	}
	m.preview.inflight = false
	m.preview.conn = nil
	m.preview.seq++
}

// openPreview shows the preview and loads it at once.
func (m *Model) openPreview() tea.Cmd {
	if m.selected() == nil {
		return nil
	}
	m.cancelPreview()
	m.modal = &previewModal{}
	m.preview = previewState{key: m.sel, seq: m.preview.seq + 1, loading: true}
	return m.peek()
}

func (p *previewModal) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	ks := k.String()
	switch ks {
	case "esc", "q":
		m.cancelPreview()
		m.modal = nil
		return nil
	case "enter":
		if s := m.selected(); s != nil && ended(*s) {
			return nil // the agent's last screen is what Enter opens
		}
		m.cancelPreview()
		m.modal = nil
		return m.attachSelected()
	case "up", "k":
		m.moveSel(-1)
		return nil
	case "down", "j":
		m.moveSel(1)
		return nil
	}
	if m.cmdMatches("session: peek", ks) {
		m.cancelPreview()
		m.modal = nil
	}
	return nil
}

func (p *previewModal) view(m *Model) string {
	hc, row := m.selectedPair()
	if row == nil {
		return ""
	}
	s := shown(*row)
	w := m.dialogWidth()
	cw := w - 4
	_, label := m.look(s)
	hints := []hint{{"enter", "attach"}, {"↑↓", "next"}, {"esc", "close"}}
	mem, cpu := "", ""
	if ended(s) {
		// The last screen of an agent that has ended: nothing to attach to,
		// and the memory and CPU are no longer the agent's.
		hints = hints[1:]
	} else {
		mem = fmtMemory(s.MemoryCurrent, s.MemoryMax)
		if c := render.FormatCPUPercent(s.CPUPercent); c != "" {
			cpu = "CPU " + c
		}
	}
	var facts []string
	for _, f := range []string{s.Agent, truncPath(homePath(hc, s.Cwd), max(cw/3, 16)), mem, cpu} {
		if f != "" {
			facts = append(facts, f)
		}
	}
	preview := m.previewLines(cw, max(m.height-9, 3))
	body := make([]string, 0, 2+len(preview))
	body = append(body, sFaint.Render(trunc(strings.Join(facts, dot), cw)), "")
	body = append(body, preview...)
	return sheet(w, "Peek · "+s.Name, label.st.Render(label.s), hints, body, toneNormal)
}

// schedulePreview loads the preview of the selected session after a short
// pause, so moving quickly through the list does not flood the host.
func (m *Model) schedulePreview() tea.Cmd {
	if !m.previewOpen() {
		return nil
	}
	m.cancelPreview()
	if m.sel == (sessKey{}) {
		m.preview = previewState{seq: m.preview.seq}
		return nil
	}
	if m.preview.key != m.sel {
		m.preview = previewState{key: m.sel, seq: m.preview.seq, loading: true}
	}
	return m.after(previewDelay, previewTickMsg{seq: m.preview.seq})
}

// peek asks the host for the selected session's newest output.
func (m *Model) peek() tea.Cmd {
	if !m.previewOpen() || m.preview.inflight || m.preview.key == (sessKey{}) {
		return nil
	}
	h := m.hostByName(m.preview.key.host)
	if h == nil || !h.online() {
		m.preview.loading = false
		if h != nil {
			m.preview.err = offlineErr(h)
		}
		return nil
	}
	if m.preview.cancel != nil {
		m.preview.cancel()
	}
	ctx, cancel := context.WithCancel(m.backgroundContext())
	m.preview.cancel = cancel
	m.preview.conn = h.conn
	m.preview.inflight = true
	key, seq, c := m.preview.key, m.preview.seq, h.conn
	return m.bgCmdFrom(ctx, func(bgCtx context.Context) tea.Msg {
		cctx, timeoutCancel := context.WithTimeout(bgCtx, 10*time.Second)
		defer timeoutCancel()
		data, cols, rows, err := c.Peek(cctx, key.id, peekBytes)
		if err != nil {
			return peekMsg{key: key, seq: seq, conn: c, err: err}
		}
		return peekMsg{key: key, seq: seq, conn: c, shot: renderScreen(data, cols, rows)}
	})
}

func (m *Model) onPeek(msg peekMsg) {
	if !m.previewOpen() || msg.seq != m.preview.seq || msg.key != m.preview.key || msg.conn != m.preview.conn {
		return // stale answer after close, selection change, or reconnect
	}
	if m.preview.cancel != nil {
		m.preview.cancel()
		m.preview.cancel = nil
	}
	m.preview.inflight, m.preview.loading = false, false
	if msg.err != nil {
		m.preview.err = msg.err
		return
	}
	m.preview.shot, m.preview.err = msg.shot, nil
}

// screenShot is a session's screen as the terminal would show it.
type screenShot struct {
	lines  []uv.Line
	bottom int // the last row worth showing: text or the cursor
	blank  bool
}

// renderScreen runs bytes through a terminal emulator of the session's size.
// The bytes are the tail of the session's output, so the first few may be the
// end of a cut sequence; the emulator shrugs those off.
func renderScreen(data []byte, cols, rows int) *screenShot {
	s := plainscreen.Render(data, cols, rows)
	return &screenShot{lines: s.Lines, bottom: s.Bottom, blank: s.Blank}
}

// view returns h rows of w cells: the bottom of the screen, cut to the width.
func (s *screenShot) view(w, h int) []string {
	top := max(0, s.bottom-h+1)
	var out []string
	for y := top; y < len(s.lines) && len(out) < h; y++ {
		out = append(out, renderCells(s.lines[y], w))
	}
	return out
}

// renderCells draws the first w cells of a line with their styles. The
// cells hold what the session printed, so each is cleaned (plainscreen.CleanCell).
func renderCells(l uv.Line, w int) string {
	if w <= 0 {
		return ""
	}
	cut := make(uv.Line, 0, w)
	for x := 0; x < len(l) && x < w; x++ {
		c := plainscreen.CleanCell(l[x])
		if c.Width > 1 && x+c.Width > w {
			c = uv.EmptyCell
		}
		cut = append(cut, c)
	}
	return cut.Render() + ansi.ResetStyle
}

// previewLines fills the preview box.
func (m *Model) previewLines(w, h int) []string {
	p := m.preview
	switch {
	case p.key != m.sel || (p.shot == nil && p.loading):
		return []string{sKey.Render(m.spinner()) + " " + sFaint.Render("Loading the last screen…")}
	case p.shot == nil && p.err != nil:
		return errorLines(p.err, w)
	case p.shot == nil:
		return []string{sFaint.Render("No screen to show.")}
	}
	var head []string
	if p.err != nil {
		msg, hint := errText(p.err)
		head = append(head, sWarning.Render(trunc("Stale preview: "+msg, w)))
		if hint != "" {
			head = append(head, sFaint.Render(trunc("Try: "+hint, w)))
		}
	}
	if p.shot.blank {
		return append(head, sFaint.Render("No output yet."))
	}
	return append(head, p.shot.view(w, max(h-len(head), 1))...)
}
